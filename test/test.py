# SPDX-FileCopyrightText: © 2024 Tiny Tapeout
# SPDX-License-Identifier: Apache-2.0

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles


# ============================================================================
# Low-Level Bus Helpers (uio_in = {unused, write_raw, read_tag, bank, addr[3:0]})
# ============================================================================
async def write_byte(dut, addr: int, data: int):
    """Write a single byte across the 2-FF synchronized write strobe."""
    dut.ui_in.value = data & 0xFF
    dut.uio_in.value = (1 << 6) | (addr & 0x3F)  # write_raw = 1
    await ClockCycles(dut.clk, 3)                # Hold across 2-FF synchronizer
    dut.uio_in.value = addr & 0x3F               # write_raw = 0
    await ClockCycles(dut.clk, 2)                # Flush 2-FF synchronizer low


async def read_byte(dut, addr: int) -> int:
    """Read a single byte from the combinational read mux."""
    dut.uio_in.value = addr & 0x3F               # write_raw = 0, addr[5]=read_tag, addr[4]=bank
    await ClockCycles(dut.clk, 1)
    val = int(dut.uo_out.value)
    dut.uio_in.value = 0x00
    return val


async def wait_status_bit(dut, mask: int, timeout_cycles: int = 400):
    """Poll Status Register (0x10) until (status & mask) != 0."""
    for _ in range(timeout_cycles):
        status = await read_byte(dut, 0x10)
        if (status & mask) != 0:
            return status
    raise AssertionError(f"Timeout waiting for status mask 0x{mask:02x}")


async def write_buffer_bytes(dut, data: bytes):
    """Write up to 16 bytes (byte 0 at 0x00 [LSB], ..., byte 15 at 0x0F [MSB])."""
    padded = data.ljust(16, b"\x00")
    for i in range(16):
        await write_byte(dut, i, padded[i])


async def read_buffer_bytes(dut) -> bytes:
    """Read 16 bytes (byte 0 at 0x00 [LSB], ..., byte 15 at 0x0F [MSB])."""
    return bytes([await read_byte(dut, i) for i in range(16)])


async def read_tag_bytes(dut) -> bytes:
    """Read 16 bytes of Authentication Tag from 0x20..0x2F (read_tag = 1)."""
    return bytes([await read_byte(dut, 0x20 + i) for i in range(16)])


# ============================================================================
# High-Level NIST SP 800-232 Ascon-AEAD128 (RTL2) Transaction Helpers
# ============================================================================
async def reset_dut(dut):
    dut.ena.value = 1
    dut.ui_in.value = 0
    dut.uio_in.value = 0
    dut.rst_n.value = 0
    await ClockCycles(dut.clk, 5)
    dut.rst_n.value = 1
    await ClockCycles(dut.clk, 3)


async def init_nonce_and_key(dut, nonce: bytes, key: bytes, decrypt: bool = False):
    # 1. Wait for ready_for_nonce (bit 0)
    await wait_status_bit(dut, 0x01)
    await write_buffer_bytes(dut, nonce)
    await write_byte(dut, 0x10, 0x81 if decrypt else 0x01)  # bit[7]=decrypt, bit[0]=load

    # 2. Wait for ready_for_key (bit 1)
    await wait_status_bit(dut, 0x02)
    await write_buffer_bytes(dut, key)
    await write_byte(dut, 0x10, 0x01)  # load = 1 (starts 12-round init)


async def skip_ad_phase(dut):
    await wait_status_bit(dut, 0x04)   # Wait for ready_for_ad (bit 2)
    await write_byte(dut, 0x10, 0x40)  # ad_empty = 1 (bit 6)


async def send_ad_block(dut, ad_blk: bytes, length: int, is_last: bool):
    await wait_status_bit(dut, 0x04)   # Wait for ready_for_ad (bit 2)
    await write_buffer_bytes(dut, ad_blk)
    ctrl = ((length & 0xF) << 2) | ((1 if is_last else 0) << 1) | 0x01
    await write_byte(dut, 0x10, ctrl)


async def send_pt_and_read_ct(dut, pt_blk: bytes, length: int, is_last: bool) -> bytes:
    await wait_status_bit(dut, 0x08)   # Wait for ready_for_pt (bit 3)
    await write_buffer_bytes(dut, pt_blk)
    ctrl = ((length & 0xF) << 2) | ((1 if is_last else 0) << 1) | 0x01
    await write_byte(dut, 0x10, ctrl)

    await wait_status_bit(dut, 0x10)   # Wait for ct_ready (bit 4)
    return await read_buffer_bytes(dut)


async def finalize_and_read_tag(dut, key: bytes) -> bytes:
    # RTL2 reloads Key at F_KEY (ready_for_key = bit 1) to avoid a dedicated 128-bit key register
    await wait_status_bit(dut, 0x02)
    await write_buffer_bytes(dut, key)
    await write_byte(dut, 0x10, 0x01)  # load = 1 (starts 12-round finalization)

    await wait_status_bit(dut, 0x20)   # Wait for finish_reg (bit 5)
    return await read_tag_bytes(dut)


# ============================================================================
# Cocotb Tests (NIST SP 800-232 Official Vectors)
# ============================================================================
@cocotb.test()
async def test_ascon_aead_suite(dut):
    """Comprehensive end-to-end NIST SP 800-232 Ascon-AEAD128 (RTL2) verification suite."""
    dut._log.info("Starting Ascon-AEAD128 (RTL2) Cocotb Verification Suite")

    clock = Clock(dut.clk, 40, unit="ns")
    cocotb.start_soon(clock.start())

    await reset_dut(dut)

    # Check bidirectional pin direction & output ties
    assert int(dut.uio_oe.value) == 0x00, f"Expected uio_oe == 0x00, got 0x{int(dut.uio_oe.value):02x}"
    assert int(dut.uio_out.value) == 0x00, f"Expected uio_out == 0x00, got 0x{int(dut.uio_out.value):02x}"

    # ------------------------------------------------------------------------
    # Test 1: 1-Block AD (8B) + 1-Block PT (5B)
    # ------------------------------------------------------------------------
    dut._log.info("Running Test 1: 1-Block AD (8B) + 1-Block PT (5B)...")
    k1 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    n1 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    await init_nonce_and_key(dut, nonce=n1, key=k1)
    await send_ad_block(dut, bytes.fromhex("a0a1a2a3a4a5a6a7"), length=8, is_last=True)
    ct0 = await send_pt_and_read_ct(dut, bytes.fromhex("b0b1b2b3b4"), length=5, is_last=True)
    tag = await finalize_and_read_tag(dut, k1)

    assert ct0[:5] == bytes.fromhex("5677c65432"), f"Test 1 CT mismatch: {ct0.hex()}"
    assert ct0[5:] == b"\x00" * 11, f"Test 1 CT zero-padding mismatch: {ct0.hex()}"
    assert tag == bytes.fromhex("3b789933da4f8d922fa7fa9ad33dbbf5"), f"Test 1 Tag mismatch: {tag.hex()}"
    dut._log.info(f"  [PASS] Test 1 CT={ct0[:5].hex()} TAG={tag.hex()}")

    # ------------------------------------------------------------------------
    # Test 2: Empty AD (ad_empty=1) + 1-Block PT (10B)
    # ------------------------------------------------------------------------
    dut._log.info("Running Test 2: Empty AD (ad_empty=1) + 1-Block PT (10B)...")
    k2 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    n2 = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
    await init_nonce_and_key(dut, nonce=n2, key=k2)
    await skip_ad_phase(dut)
    ct0 = await send_pt_and_read_ct(dut, bytes.fromhex("0102030405060708090a"), length=10, is_last=True)
    tag = await finalize_and_read_tag(dut, k2)

    assert ct0[:10] == bytes.fromhex("c9e0ffc9054fe4c5c2cb"), f"Test 2 CT mismatch: {ct0.hex()}"
    assert tag == bytes.fromhex("7b6cd2945dadca75ca8be8e8b6cab360"), f"Test 2 Tag mismatch: {tag.hex()}"
    dut._log.info(f"  [PASS] Test 2 CT={ct0[:10].hex()} TAG={tag.hex()}")

    # ------------------------------------------------------------------------
    # Test 3: Empty AD (ad_empty=1) + Empty PT (0B)
    # ------------------------------------------------------------------------
    dut._log.info("Running Test 3: Empty AD (ad_empty=1) + Empty PT (0B)...")
    k3 = bytes.fromhex("fedcba9876543210fedcba9876543210")
    n3 = bytes.fromhex("0123456789abcdef0123456789abcdef")
    await init_nonce_and_key(dut, nonce=n3, key=k3)
    await skip_ad_phase(dut)
    ct0 = await send_pt_and_read_ct(dut, b"\xff" * 16, length=0, is_last=True)
    tag = await finalize_and_read_tag(dut, k3)

    assert ct0 == b"\x00" * 16, f"Test 3 CT mismatch: {ct0.hex()}"
    assert tag == bytes.fromhex("d6ad6ab98707a46ec621c22bc5f42f1a"), f"Test 3 Tag mismatch: {tag.hex()}"
    dut._log.info(f"  [PASS] Test 3 TAG={tag.hex()}")

    # ------------------------------------------------------------------------
    # Test 4: 2-Block AD (16B + 7B) + 1-Block PT (9B)
    # ------------------------------------------------------------------------
    dut._log.info("Running Test 4: 2-Block AD (16B + 7B) + 1-Block PT (9B)...")
    k4 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    n4 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    await init_nonce_and_key(dut, nonce=n4, key=k4)
    await send_ad_block(dut, bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"), length=0, is_last=False)
    await send_ad_block(dut, bytes.fromhex("b0b1b2b3b4b5b6"), length=7, is_last=True)
    ct0 = await send_pt_and_read_ct(dut, bytes.fromhex("c0c1c2c3c4c5c6c7c8"), length=9, is_last=True)
    tag = await finalize_and_read_tag(dut, k4)

    assert ct0[:9] == bytes.fromhex("eda3c2f116664b3f19"), f"Test 4 CT mismatch: {ct0.hex()}"
    assert tag == bytes.fromhex("b08157197e1a8d3f10f3974a4aca3ada"), f"Test 4 Tag mismatch: {tag.hex()}"
    dut._log.info(f"  [PASS] Test 4 CT={ct0[:9].hex()} TAG={tag.hex()}")

    # ------------------------------------------------------------------------
    # Test 5: 1-Block AD (4B) + 2-Block PT (16B + 11B)
    # ------------------------------------------------------------------------
    dut._log.info("Running Test 5: 1-Block AD (4B) + 2-Block PT (16B + 11B)...")
    k5 = bytes.fromhex("5555555555555555aaaaaaaaaaaaaaaa")
    n5 = bytes.fromhex("1234567890abcdef1234567890abcdef")
    await init_nonce_and_key(dut, nonce=n5, key=k5)
    await send_ad_block(dut, bytes.fromhex("deadbeef"), length=4, is_last=True)
    ct0 = await send_pt_and_read_ct(dut, bytes.fromhex("00112233445566778899aabbccddeeff"), length=0, is_last=False)
    ct1 = await send_pt_and_read_ct(dut, bytes.fromhex("ffeeddccbbaa9988776655"), length=11, is_last=True)
    tag = await finalize_and_read_tag(dut, k5)

    assert ct0 == bytes.fromhex("6b77b8a8e2fe70b1ac8981540eabdffc"), f"Test 5 CT[0] mismatch: {ct0.hex()}"
    assert ct1[:11] == bytes.fromhex("720dd0e8b551e353766fa7"), f"Test 5 CT[1] mismatch: {ct1.hex()}"
    assert tag == bytes.fromhex("6b2715b67ad33d590a919505390cdcd9"), f"Test 5 Tag mismatch: {tag.hex()}"
    dut._log.info(f"  [PASS] Test 5 CT0={ct0.hex()} CT1={ct1[:11].hex()} TAG={tag.hex()}")

    # ------------------------------------------------------------------------
    # Test 6: Decrypt 1-Block AD (8B) + 1-Block CT (5B) + Tag Match
    # ------------------------------------------------------------------------
    dut._log.info("Running Test 6: Decrypt 1-Block AD (8B) + 1-Block CT (5B)...")
    await init_nonce_and_key(dut, nonce=n1, key=k1, decrypt=True)
    await send_ad_block(dut, bytes.fromhex("a0a1a2a3a4a5a6a7"), length=8, is_last=True)
    pt0 = await send_pt_and_read_ct(dut, bytes.fromhex("5677c65432"), length=5, is_last=True)
    tag = await finalize_and_read_tag(dut, k1)
    assert pt0[:5] == bytes.fromhex("b0b1b2b3b4"), f"Test 6 PT mismatch: {pt0.hex()}"
    assert tag == bytes.fromhex("3b789933da4f8d922fa7fa9ad33dbbf5"), f"Test 6 Tag mismatch: {tag.hex()}"
    dut._log.info(f"  [PASS] Test 6 PT={pt0[:5].hex()} TAG={tag.hex()}")

    # ------------------------------------------------------------------------
    # Test 7: Decrypt 1-Block AD (4B) + 2-Block CT (16B + 11B) + Tag Match
    # ------------------------------------------------------------------------
    dut._log.info("Running Test 7: Decrypt 1-Block AD (4B) + 2-Block CT (16B + 11B)...")
    await init_nonce_and_key(dut, nonce=n5, key=k5, decrypt=True)
    await send_ad_block(dut, bytes.fromhex("deadbeef"), length=4, is_last=True)
    pt0 = await send_pt_and_read_ct(dut, bytes.fromhex("6b77b8a8e2fe70b1ac8981540eabdffc"), length=0, is_last=False)
    pt1 = await send_pt_and_read_ct(dut, bytes.fromhex("720dd0e8b551e353766fa7"), length=11, is_last=True)
    tag = await finalize_and_read_tag(dut, k5)
    assert pt0 == bytes.fromhex("00112233445566778899aabbccddeeff"), f"Test 7 PT[0] mismatch: {pt0.hex()}"
    assert pt1[:11] == bytes.fromhex("ffeeddccbbaa9988776655"), f"Test 7 PT[1] mismatch: {pt1.hex()}"
    assert tag == bytes.fromhex("6b2715b67ad33d590a919505390cdcd9"), f"Test 7 Tag mismatch: {tag.hex()}"
    dut._log.info(f"  [PASS] Test 7 PT0={pt0.hex()} PT1={pt1[:11].hex()} TAG={tag.hex()}")

    # ------------------------------------------------------------------------
    # Test 8: Negative Test — Tampered Ciphertext Must Produce Mismatched Tag
    # ------------------------------------------------------------------------
    dut._log.info("Running Test 8: Negative tampered-ciphertext tag mismatch...")
    await init_nonce_and_key(dut, nonce=n1, key=k1, decrypt=True)
    await send_ad_block(dut, bytes.fromhex("a0a1a2a3a4a5a6a7"), length=8, is_last=True)
    await send_pt_and_read_ct(dut, bytes.fromhex("5677c65433"), length=5, is_last=True)
    tag = await finalize_and_read_tag(dut, k1)
    assert tag != bytes.fromhex("3b789933da4f8d922fa7fa9ad33dbbf5"), "Test 8 tampered CT unexpectedly matched tag"
    dut._log.info("  [PASS] Test 8 tampered CT produced mismatched tag")

    dut._log.info("All Ascon-AEAD128 (RTL2 Encrypt+Decrypt) Cocotb tests PASSED!")
