#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LED 下行信道发送端（USBKeylogger，PC → 设备），pyhidapi 参考实现。

协议（时序无关，符号驱动，详见 docs/led_channel.md）：
  符号 = LED 字节的一次变化。灯数 n（--lamps，2 或 3，默认 3）：
    n=3：Scroll = 时钟位（每符号翻转），Num/Caps = 数据位（每符号 2 bit）
    n=2：Caps   = 时钟位（每符号翻转），Num      = 数据位（每符号 1 bit）
  数据位 LSB 优先拼成比特流，每 8 bit 一个字节。
  帧：[前导 ≥6 符号数据全 0][0x7E][LEN 1..64][DATA][CRC8/SMBUS 覆盖
       LEN+DATA][结束 0x7E]。

  LED 状态只能随 CH9350 ~1s 心跳上线（延迟抖动 24ms~1028ms），所以每个
  符号必须保持足够长时间保证至少被采到一次（--hold 默认 1.5s）。
  发送完成后恢复键盘原 LED 状态。

用法：
  python led_sender.py --vid 0x1a2c --pid 0x0b2a 48656C6C6F
  python led_sender.py --vid 0x1a2c --pid 0x0b2a --file payload.bin
  python led_sender.py --vid 0x1a2c --pid 0x0b2a --lamps 2 --hold 2.0 48656C6C6F
"""

import argparse
import sys
import time

MAX_LEN = 64
START_BYTE = 0x7E


def crc8_smbus(data):
    """CRC8/SMBUS：poly 0x07, init 0x00, 无反射。与 ESP 端 ledRxCrc8() 一致。"""
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if (crc & 0x80) else (crc << 1) & 0xFF
    return crc


def build_frame(payload):
    """payload(bytes, 1..64) -> 帧 0x7E LEN DATA CRC8 0x7E"""
    if not 1 <= len(payload) <= MAX_LEN:
        raise ValueError("数据长度必须为 1..%d 字节" % MAX_LEN)
    body = bytes([len(payload)]) + payload          # CRC 覆盖 LEN+DATA
    return bytes([START_BYTE]) + body + bytes([crc8_smbus(body)]) + bytes([START_BYTE])


def frame_to_symbols(frame, lamps, preamble):
    """帧 -> 符号列表。符号 = 数据位值（0..2^(lamps-1)-1）。
    比特流：每字节 LSB 优先；符号内 bit0=Num，bit1=Caps（仅 3 灯）。"""
    data_bits = lamps - 1
    bits = []
    for b in frame:
        for k in range(8):
            bits.append((b >> k) & 1)
    syms = [0] * preamble
    for i in range(0, len(bits), data_bits):
        v = 0
        for k in range(data_bits):
            v |= bits[i + k] << k
        syms.append(v)
    return syms


class HidLed:
    """pyhidapi LED 控制：send_feature_report 失败则回退 write 输出报告。
    HID 输出报告无读回，本地维护影子状态。"""

    def __init__(self, vid, pid):
        import hid
        self.dev = hid.device()
        self.dev.open(vid, pid)
        self.state = [False, False, False]      # [Num, Caps, Scroll]

    def get(self):
        return tuple(self.state)

    def set(self, num, caps, scroll):
        led_byte = (1 if num else 0) | (2 if caps else 0) | (4 if scroll else 0)
        try:
            self.dev.send_feature_report([0x00, led_byte])
        except Exception:
            self.dev.write([0x00, led_byte])
        self.state = [bool(num), bool(caps), bool(scroll)]


def send_payload(led, payload, lamps, hold_s, preamble, log=print):
    """读当前状态作为 CLK 基线 → 前导 → 帧符号 → 恢复 LED。"""
    orig = led.get()                            # (num, caps, scroll)
    clk_idx = 2 if lamps == 3 else 1            # Scroll / Caps
    clk = orig[clk_idx]                         # CLK 基线
    frame = build_frame(payload)
    syms = frame_to_symbols(frame, lamps, preamble)
    data_bits = lamps - 1
    est_min = len(syms) * hold_s / 60.0

    log("帧内容: %s（%d 字节）" % (frame.hex(' ').upper(), len(frame)))
    log("灯数 %d（每符号 %d bit），前导 %d 符号，共 %d 符号，保持 %.1fs/符号，"
        "预计约 %.1f 分钟" % (lamps, data_bits, preamble, len(syms), hold_s, est_min))

    def set_lamps(clk, v):
        # v 的 bit0=Num，bit1=Caps（仅 3 灯）；时钟位 = clk
        num = bool(v & 1)
        caps = bool(v & 2) if lamps == 3 else clk
        scroll = clk if lamps == 3 else orig[2]
        led.set(num, caps, scroll)

    try:
        sym_idx = 0
        # 前导：数据位全 0，时钟位交替
        for i in range(preamble):
            clk = not clk
            set_lamps(clk, 0)
            time.sleep(hold_s)
            sym_idx += 1
        # 帧符号（按字节打印进度）
        per_byte = 8 // data_bits               # 每字节符号数
        for bi, b in enumerate(frame):
            log("字节 %d/%d: 0x%02X" % (bi + 1, len(frame), b))
            for _ in range(per_byte):
                v = syms[sym_idx]
                clk = not clk
                set_lamps(clk, v)
                time.sleep(hold_s)
                sym_idx += 1
    finally:
        led.set(*orig)                          # 恢复三个 LED 到传输前状态
        log("已恢复 LED 到传输前状态 (Num=%d Caps=%d Scroll=%d)"
            % tuple(int(x) for x in orig))
    log("发送完成。")


def parse_int(s):
    return int(s, 0)


def main(argv=None):
    ap = argparse.ArgumentParser(description="LED 下行信道发送端（PC → USBKeylogger，pyhidapi）")
    ap.add_argument('hexdata', nargs='?', help="十六进制数据字符串，如 48656C6C6F")
    ap.add_argument('--file', help="从文件读入二进制数据（最长 %d 字节）" % MAX_LEN)
    ap.add_argument('--vid', type=parse_int, required=True, help="键盘 VID（如 0x1a2c）")
    ap.add_argument('--pid', type=parse_int, required=True, help="键盘 PID（如 0x0b2a）")
    ap.add_argument('--lamps', type=int, choices=[2, 3], default=3,
                    help="灯数（默认 3）：3=Num+Caps 数据/Scroll 时钟；2=Num 数据/Caps 时钟")
    ap.add_argument('--hold', type=float, default=1.5,
                    help="符号保持秒数（默认 1.5；须 ≥1 个 CH9350 心跳周期）")
    ap.add_argument('--preamble', type=int, default=8, help="前导符号数（默认 8，≥6）")
    args = ap.parse_args(argv)

    if args.file:
        with open(args.file, 'rb') as f:
            payload = f.read()
        if len(payload) > MAX_LEN:
            ap.error("文件超过 %d 字节（%d 字节）" % (MAX_LEN, len(payload)))
        if len(payload) == 0:
            ap.error("文件为空")
    elif args.hexdata:
        hx = ''.join(args.hexdata.split())
        try:
            payload = bytes.fromhex(hx)
        except ValueError:
            ap.error("十六进制字符串无效: %r" % args.hexdata)
        if not 1 <= len(payload) <= MAX_LEN:
            ap.error("数据长度必须为 1..%d 字节（当前 %d）" % (MAX_LEN, len(payload)))
    else:
        ap.error("请提供十六进制数据或 --file")

    if args.hold < 1.0:
        print("警告：hold < 1.0s 可能错过 ~1s 心跳采样，建议 ≥ 1.5", file=sys.stderr)
    if args.preamble < 6:
        ap.error("preamble 必须 ≥ 6（解码端锁定要求）")

    led = HidLed(args.vid, args.pid)
    print("数据: %s（%d 字节）" % (payload.hex(' ').upper(), len(payload)))
    send_payload(led, payload, args.lamps, args.hold, args.preamble)
    return 0


if __name__ == '__main__':
    sys.exit(main())
