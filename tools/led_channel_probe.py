#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LED 隐蔽信道可行性测量工具（USBKeylogger / CH9350 成对模式）

原理背景：
  PC 切换键盘 LED 后，上位机 CH9350 把 LED 状态放在 11 字节状态应答帧
  57 AB 12 [PID1][PID1][PID2][PID2] [LED] [状态] [AC] [20]
  的 Byte[7]（bit0=NumLock bit1=CapsLock bit2=ScrollLock）中，
  经下行 UART 线（上位机 TXD -> 下位机 RXD）发给下位机。
  手册称该帧是对下位机 0x82 心跳（约 1s 一次）的应答，但是否会在
  PC 改变 LED 时"立即"下发，手册未说明 —— 本脚本用于实测这一点。

接线（需要一根飞线 + 一个 USB-TTL 转串口）：
  USB-TTL 的 RX  <-- 上位机 CH9350(U5, 靠电脑侧 USB 公座) 的 TXD(Pin27)
                     （即 U5 TXD -> U6 RXD 这条下行线上的任意可焊点）
  USB-TTL 的 GND <-- 板子 GND
  设备正常串接在 PC 与键盘之间工作，ESP 部分不用动。

用法（Windows）：
  只监听:            python led_channel_probe.py sniff COM5
  只翻转 ScrollLock: python led_channel_probe.py toggle --interval 0.15 --count 60
  联合测量(推荐):    python led_channel_probe.py run COM5 --interval 0.15 --count 60

联合测量会：后台线程按固定间隔翻转 Scroll Lock，同时解析串口帧流，
结束后输出每次 LED 字节变化的延迟分布，据此判断：
  - 延迟中位数 ≈ 翻转间隔的一半以下  -> 上位机立即转发，速率可达几十 bps
  - 延迟呈 1 秒整倍数分布           -> 受 1s 心跳限制，速率上限约 1 bit/s
"""

import argparse
import sys
import threading
import time

BAUD = 115200  # CH9350 BAUD1/BAUD0 默认内部上拉 = 115200 8N1

# ---------------------------------------------------------------- Scroll Lock
def toggle_scroll_lock():
    """通过 Win32 keybd_event 模拟按下/松开 Scroll Lock。
    Windows 会把 LED 状态 Set_Report 给所有 HID 键盘（含 CH9350-A）。"""
    import ctypes
    VK_SCROLL = 0x91
    KEYEVENTF_KEYUP = 0x02
    ctypes.windll.user32.keybd_event(VK_SCROLL, 0x45, 0, 0)
    ctypes.windll.user32.keybd_event(VK_SCROLL, 0x45, KEYEVENTF_KEYUP, 0)


def toggle_worker(interval, count, toggle_times, stop_evt):
    for _ in range(count):
        if stop_evt.is_set():
            break
        toggle_scroll_lock()
        toggle_times.append(time.perf_counter())
        time.sleep(interval)


# ----------------------------------------------------------------- 帧解析
# CH9350 成对模式帧：57 AB CMD ...
#   0x12: 固定 11 字节（上位机 -> 下位机，Byte[7] = LED 状态）
#   0x82: 固定 4 字节（下位机状态请求心跳，下行线上一般看不到，保留防御）
#   0x83: 4 + LEN 字节（LEN 为第 4 字节）
#   0x88: 4 + LEN 字节
FIXED_LEN = {0x12: 11, 0x82: 4}
VAR_LEN = (0x83, 0x88, 0x81, 0x80, 0x85, 0x86, 0x87)


def frame_len(cmd, next_byte):
    if cmd in FIXED_LEN:
        return FIXED_LEN[cmd]
    if cmd in VAR_LEN:
        return 4 + next_byte
    return None


class FrameParser:
    """从字节流中切出完整帧，无法识别的内容按字节丢弃并重新同步。"""

    def __init__(self):
        self.buf = bytearray()

    def feed(self, data):
        frames = []
        self.buf += data
        while True:
            # 找同步头 57 AB
            i = self.buf.find(b"\x57\xab")
            if i < 0:
                # 保留末尾可能是半个同步头的 0x57
                self.buf = self.buf[-1:] if self.buf.endswith(b"\x57") else bytearray()
                break
            if i > 0:
                del self.buf[:i]
            if len(self.buf) < 3:
                break
            cmd = self.buf[2]
            if cmd in FIXED_LEN:
                need = FIXED_LEN[cmd]
            elif cmd in VAR_LEN:
                if len(self.buf) < 4:
                    break
                need = 4 + self.buf[3]
                if need > 64:  # 防御：长度异常视为误同步
                    del self.buf[0]
                    continue
            else:
                del self.buf[0]  # 未知命令，滑窗重同步
                continue
            if len(self.buf) < need:
                break
            frames.append(bytes(self.buf[:need]))
            del self.buf[:need]
        return frames


# -------------------------------------------------------------------- 监听
def sniff(port, duration, toggle_times=None, verbose=False):
    import serial

    ser = serial.Serial(port, BAUD, timeout=0.1)
    print(f"[sniff] 已打开 {port} @ {BAUD} 8N1，监听 {duration:.0f}s ...")
    parser = FrameParser()
    t0 = time.perf_counter()
    led_events = []          # (t, led_byte) —— LED 字节发生变化的时刻
    last_led = None
    cnt_12 = cnt_other = 0
    other_cmds = {}
    raw_bytes = 0            # 原始字节计数，用于区分"无数据"与"解析失败"
    raw_sample = bytearray()

    while time.perf_counter() - t0 < duration:
        data = ser.read(256)
        if not data:
            continue
        raw_bytes += len(data)
        if len(raw_sample) < 64:
            raw_sample += data[: 64 - len(raw_sample)]
        now = time.perf_counter()
        for fr in parser.feed(data):
            cmd = fr[2]
            if cmd == 0x12:
                cnt_12 += 1
                led = fr[7] & 0x07
                if verbose:
                    print(f"[{now - t0:8.3f}s] 12帧 {fr.hex(' ')}  LED={led:03b}b")
                if last_led is not None and led != last_led:
                    led_events.append((now, led))
                    print(f"[{now - t0:8.3f}s] *** LED 字节变化: {last_led:03b} -> {led:03b} "
                          f"(ScrollLock={'亮' if led & 4 else '灭'})")
                last_led = led
            else:
                cnt_other += 1
                other_cmds[cmd] = other_cmds.get(cmd, 0) + 1
                if verbose:
                    print(f"[{now - t0:8.3f}s] cmd={cmd:02X} len={len(fr)} {fr.hex(' ')}")

    ser.close()
    print(f"\n[sniff] 统计: 原始字节 {raw_bytes}, 0x12 帧 {cnt_12} 个, 其他帧 {cnt_other} 个 "
          f"{ {hex(k): v for k, v in other_cmds.items() } }")
    if cnt_12 == 0:
        if raw_bytes == 0:
            print("[sniff] 串口完全没有收到数据！请检查：1) USB-TTL RX 是否接在排针 RX "
                  "2) 共地是否可靠 3) 串口是否被其他程序占用")
        else:
            print(f"[sniff] 收到 {raw_bytes} 字节但未解析出 0x12 帧，前 64 字节：")
            print("       ", bytes(raw_sample).hex(" "))
            print("[sniff] 可能是波特率不对或接的是上行线")
        return None
    if cnt_12 > 0:
        # 心跳周期估计
        print(f"[sniff] 0x12 帧平均间隔 ≈ {duration / cnt_12:.2f}s")
    return led_events


# -------------------------------------------------------------------- 联合测量
def run(port, interval, count, settle=3.0):
    import serial  # noqa: F401  (提前确认 pyserial 可用)

    print(f"[run] 翻转间隔 {interval*1000:.0f}ms × {count} 次；先静默 {settle:.0f}s 观察心跳基线")
    toggle_times = []
    stop_evt = threading.Event()

    result = {}

    def sniff_thread():
        result['events'] = sniff(port, settle + interval * count + 3.0,
                                 toggle_times=toggle_times, verbose=False)

    th = threading.Thread(target=sniff_thread, daemon=True)
    th.start()
    time.sleep(settle)  # 基线观察期

    print(f"[run] 开始翻转 Scroll Lock ...")
    tw = threading.Thread(target=toggle_worker,
                          args=(interval, count, toggle_times, stop_evt))
    tw.start()
    tw.join()
    print(f"[run] 翻转结束，等待尾部帧 ...")
    th.join()

    events = result.get('events')
    if events is None or not toggle_times:
        print("[run] 数据不足，无法计算延迟。")
        return

    # 每次 LED 变化，归因到最近的一次翻转，计算延迟
    lat = []
    ti = 0
    for et, _ in events:
        while ti < len(toggle_times) - 1 and toggle_times[ti + 1] <= et:
            ti += 1
        lat.append(et - toggle_times[ti])

    captured = len(events)
    print(f"\n===== 测量结果 =====")
    print(f"翻转次数: {len(toggle_times)}, 捕获到 LED 变化: {captured} "
          f"({100.0 * captured / len(toggle_times):.0f}%)")
    if lat:
        lat_s = sorted(lat)
        med = lat_s[len(lat_s) // 2]
        print(f"LED 变化延迟: min={min(lat)*1000:.0f}ms  median={med*1000:.0f}ms  "
              f"max={max(lat)*1000:.0f}ms")
    print()
    if captured >= len(toggle_times) * 0.9 and lat and med < interval:
        print("结论倾向: 上位机【立即转发】LED 变化，延迟低于翻转周期，")
        print("          信道速率可达数十 bps，任务书的 20ms 半周期量级有戏。")
    else:
        print("结论倾向: LED 变化受【1s 心跳】限制或大量丢失，")
        print("          信道速率上限约 1 bit/s 量级，需按低速率重新设计协议。")
        print("建议: 用 sniff --verbose 模式再观察一次原始帧间隔加以确认。")


# -------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="CH9350 LED 隐蔽信道可行性测量")
    sub = ap.add_subparsers(dest="mode", required=True)

    p = sub.add_parser("sniff", help="只监听下行线")
    p.add_argument("port", help="USB-TTL 串口，如 COM5")
    p.add_argument("--duration", type=float, default=30, help="监听时长(秒)")
    p.add_argument("--verbose", action="store_true", help="打印所有原始帧")

    p = sub.add_parser("toggle", help="只翻转 Scroll Lock(不接串口)")
    p.add_argument("--interval", type=float, default=0.15, help="翻转间隔(秒)")
    p.add_argument("--count", type=int, default=60, help="翻转次数")

    p = sub.add_parser("run", help="联合测量(翻转+监听)")
    p.add_argument("port", help="USB-TTL 串口，如 COM5")
    p.add_argument("--interval", type=float, default=0.15, help="翻转间隔(秒)")
    p.add_argument("--count", type=int, default=60, help="翻转次数")

    args = ap.parse_args()

    if args.mode == "toggle":
        print(f"[toggle] {args.interval*1000:.0f}ms 间隔翻转 {args.count} 次 Scroll Lock ...")
        t0 = time.perf_counter()
        for i in range(args.count):
            toggle_scroll_lock()
            if i % 10 == 0:
                print(f"  {i}/{args.count}")
            time.sleep(args.interval)
        print(f"[toggle] 完成，用时 {time.perf_counter() - t0:.1f}s")
    elif args.mode == "sniff":
        sniff(args.port, args.duration, verbose=args.verbose)
    elif args.mode == "run":
        run(args.port, args.interval, args.count)


if __name__ == "__main__":
    main()
