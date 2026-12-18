#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LED 下行接收解码器离线自检（与固件 ledRxOnSymbol/ledRxOnByte 逻辑等价）。

场景覆盖：
  1. 3 灯正常帧（含心跳重复采样去重）
  2. CRC 错误帧 → 拒绝
  3. 时钟位断裂序列（用户手动按灯干扰）→ 中止
  4. 连续相同数据位符号（长 0/长 1 比特流）→ 正常解码
  5. 2 灯模式正常帧
  6. IDLE 中穿插干扰符号后再发正常帧 → 正常解码
退出码 0 = 全部通过。
"""

import sys

START_BYTE = 0x7E
MAX_LEN = 64
PREAMBLE_MIN = 6


def crc8_smbus(data):
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if (crc & 0x80) else (crc << 1) & 0xFF
    return crc


def build_frame(payload):
    body = bytes([len(payload)]) + payload
    return bytes([START_BYTE]) + body + bytes([crc8_smbus(body)]) + bytes([START_BYTE])


def frame_to_symbols(frame, lamps, preamble):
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


class RefDecoder:
    """Python 参考解码器：逐行镜像固件 ledRxOnSymbol()/ledRxOnByte()。"""

    def __init__(self, lamps=3):
        self.lamps = lamps
        self.clk_mask = 0x04 if lamps == 3 else 0x02
        self.data_bits = lamps - 1
        self.state = 'IDLE'
        self.last_byte = 0
        self.byte_seen = False
        self.zero_count = 0
        self.window = 0
        self.bit_acc = 0
        self.bit_count = 0
        self.frame = bytearray()
        self.byte_idx = 0
        self.data_len = 0
        self.done = []          # 解码完成的 payload 列表
        self.jam = 0            # 时钟位未翻转计数
        self.crc_err = 0
        self.len_err = 0

    def abort(self):
        self.state = 'IDLE'
        self.zero_count = 0

    def feed_led_byte(self, sample):
        """对应固件 LU_READ12 收齐后的处理：锁定键同步略去，只做去重+符号。"""
        if not self.byte_seen:
            self.byte_seen = True
            self.last_byte = sample
            return
        if sample != self.last_byte:
            self.on_symbol(sample)

    def on_byte(self, b):
        if self.byte_idx == 0:
            if b == 0 or b > MAX_LEN:
                self.len_err += 1
                self.abort()
                return
            self.data_len = b
            self.frame = bytearray([b])
            self.byte_idx = 1
            return
        if self.byte_idx <= self.data_len:
            self.frame.append(b)
            self.byte_idx += 1
            return
        if self.byte_idx == self.data_len + 1:
            crc = crc8_smbus(bytes(self.frame))
            if crc != b:
                self.crc_err += 1
                self.abort()
                return
            self.byte_idx += 1
            return
        if b != START_BYTE:
            self.crc_err += 1
            self.abort()
            return
        self.done.append(bytes(self.frame[1:]))
        self.abort()

    def on_symbol(self, sample):
        clk = 1 if (sample & self.clk_mask) else 0
        prev = 1 if (self.last_byte & self.clk_mask) else 0
        if clk == prev:
            self.jam += 1
            self.last_byte = sample
            self.abort()
            return
        self.last_byte = sample
        data = sample & 0x03 if self.data_bits == 2 else sample & 0x01

        if self.state == 'IDLE':
            if data == 0:
                self.zero_count += 1
                if self.zero_count == PREAMBLE_MIN:
                    self.state = 'ARMED'
                    self.window = 0
            else:
                self.zero_count = 0
            return

        if self.state == 'ARMED':
            for k in range(self.data_bits):
                self.window = ((self.window << 1) | ((data >> k) & 1)) & 0xFF
            if self.window == START_BYTE:
                self.state = 'RECV'
                self.bit_acc = 0
                self.bit_count = 0
                self.byte_idx = 0
                self.data_len = 0
            return

        # RECV
        for k in range(self.data_bits):
            self.bit_acc |= ((data >> k) & 1) << self.bit_count
            self.bit_count += 1
            if self.bit_count == 8:
                self.bit_count = 0
                b = self.bit_acc
                self.bit_acc = 0
                self.on_byte(b)
                if self.state != 'RECV':
                    return


def symbols_to_led_bytes(syms, lamps, clk0=False):
    """符号序列 -> LED 字节序列（时钟位从 clk0 开始每符号翻转）。"""
    clk_mask = 0x04 if lamps == 3 else 0x02
    clk = clk0
    out = []
    for v in syms:
        clk = not clk
        byte = v & 0x03 if lamps == 3 else v & 0x01
        if clk:
            byte |= clk_mask
        out.append(byte)
    return out


def feed_stream(dec, led_bytes, repeats=3):
    """模拟心跳：每个 LED 字节连续采 repeats 次（验证相邻重复去重）。"""
    for b in led_bytes:
        for _ in range(repeats):
            dec.feed_led_byte(b)


def scenario(name, fn):
    fn()
    print("[selftest] %s: OK" % name)


def test_normal_3lamps():
    payload = b"Hello LED ch!"
    lamps = 3
    syms = frame_to_symbols(build_frame(payload), lamps, preamble=8)
    dec = RefDecoder(lamps)
    feed_stream(dec, symbols_to_led_bytes(syms, lamps))
    assert dec.done == [payload], ("解码不一致", dec.done, payload)


def test_crc_error():
    payload = b"CRC test 123"
    frame = bytearray(build_frame(payload))
    frame[3] ^= 0x01                          # 篡改一个数据字节
    lamps = 3
    syms = frame_to_symbols(bytes(frame), lamps, preamble=8)
    dec = RefDecoder(lamps)
    feed_stream(dec, symbols_to_led_bytes(syms, lamps))
    assert dec.done == [], "篡改帧未被拒绝"
    assert dec.crc_err >= 1


def test_clock_break():
    payload = b"CLK break!"
    lamps = 3
    syms = frame_to_symbols(build_frame(payload), lamps, preamble=8)
    led_bytes = symbols_to_led_bytes(syms, lamps)
    dec = RefDecoder(lamps)
    # 喂前 12 个符号后注入一个时钟位不翻转的干扰符号（数据位变化）
    for b in led_bytes[:12]:
        dec.feed_led_byte(b)
    jam_byte = dec.last_byte ^ 0x01           # 只翻 Num，不翻时钟位
    dec.feed_led_byte(jam_byte)
    assert dec.jam == 1 and dec.state == 'IDLE', "时钟位断裂未被识别为干扰"
    # 之后残流也不应解出任何帧
    feed_stream(dec, led_bytes[12:])
    assert dec.done == []


def test_repeated_data():
    payload = bytes([0x00] * 8 + [0xFF] * 8)  # 长 0/长 1 比特流
    lamps = 3
    syms = frame_to_symbols(build_frame(payload), lamps, preamble=8)
    # 构造检查：存在长游程的连续相同符号（8 个 0x00 字节 = 32 个数据 0 符号）
    longest = 1
    for i in range(1, len(syms)):
        run = 1
        while i < len(syms) and syms[i] == syms[i - 1]:
            run += 1
            i += 1
        longest = max(longest, run)
    assert longest >= 32, "构造检查：应存在 ≥32 的连续相同符号游程"
    dec = RefDecoder(lamps)
    feed_stream(dec, symbols_to_led_bytes(syms, lamps))
    assert dec.done == [payload], ("重复符号解码失败", dec.done)


def test_2lamps():
    payload = b"Two lamps ok"
    lamps = 2
    syms = frame_to_symbols(build_frame(payload), lamps, preamble=8)
    dec = RefDecoder(lamps)
    feed_stream(dec, symbols_to_led_bytes(syms, lamps))
    assert dec.done == [payload], ("2 灯解码不一致", dec.done, payload)


def test_idle_jam_then_frame():
    payload = b"after jam"
    lamps = 3
    dec = RefDecoder(lamps)
    # 用户在 IDLE 乱按 Num/Caps（时钟位不翻的孤立符号）
    dec.feed_led_byte(0x00)
    for b in [0x01, 0x02, 0x03, 0x00, 0x02, 0x01]:
        dec.feed_led_byte(b)
    assert dec.done == [] and dec.jam >= 5, "干扰符号统计异常"
    # 随后正常帧仍可解码
    syms = frame_to_symbols(build_frame(payload), lamps, preamble=8)
    led_bytes = symbols_to_led_bytes(syms, lamps, clk0=bool(dec.last_byte & 0x04))
    feed_stream(dec, led_bytes)
    assert dec.done == [payload], ("干扰后解码失败", dec.done)


def main():
    scenario("3 灯正常帧（含重复采样去重）", test_normal_3lamps)
    scenario("CRC 错误帧拒绝", test_crc_error)
    scenario("时钟位断裂干扰中止", test_clock_break)
    scenario("连续相同数据位符号（长0/长1）", test_repeated_data)
    scenario("2 灯模式正常帧", test_2lamps)
    scenario("IDLE 干扰后正常帧", test_idle_jam_then_frame)
    print("[selftest] ALL PASS")
    return 0


if __name__ == '__main__':
    sys.exit(main())
