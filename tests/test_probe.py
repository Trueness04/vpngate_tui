import struct

from vpngate_tui import ovpn_reset, ovpn_reset_reply


def test_udp_reset_packet_has_valid_v2_layout():
    sid = bytes.fromhex("0102030405060708")
    packet = ovpn_reset(sid, tcp=False)
    assert packet == bytes([7 << 3]) + sid + struct.pack("!I", 0)
    assert len(packet) == 13


def test_tcp_reset_packet_has_two_byte_length_prefix():
    sid = bytes.fromhex("0102030405060708")
    packet = ovpn_reset(sid, tcp=True)
    assert struct.unpack("!H", packet[:2])[0] == 13
    assert packet[2:] == ovpn_reset(sid, tcp=False)


def test_accepts_only_matching_server_hard_reset():
    sid = bytes.fromhex("0102030405060708")
    reply = bytes([8 << 3]) + sid + struct.pack("!I", 0)
    assert ovpn_reset_reply(reply, sid, tcp=False)
    assert ovpn_reset_reply(struct.pack("!H", len(reply)) + reply, sid, tcp=True)


def test_rejects_wrong_opcode_session_and_truncated_reply():
    sid = bytes.fromhex("0102030405060708")
    other = bytes.fromhex("0807060504030201")
    reply = bytes([8 << 3]) + sid + struct.pack("!I", 0)
    assert not ovpn_reset_reply(None, sid, tcp=False)
    assert not ovpn_reset_reply(reply[:8], sid, tcp=False)
    assert not ovpn_reset_reply(bytes([7 << 3]) + sid + struct.pack("!I", 0), sid, tcp=False)
    assert not ovpn_reset_reply(bytes([8 << 3]) + other + struct.pack("!I", 0), sid, tcp=False)
    assert not ovpn_reset_reply(struct.pack("!H", 99) + reply, sid, tcp=True)


def test_parse_ovpn_keeps_udp_transport_and_configured_port():
    from vpngate_tui import parse_ovpn

    cfg = "client\\nproto udp4\\nremote 198.51.100.10 1194\\n"
    assert parse_ovpn(cfg) == ("udp", 1194)


def test_parse_ovpn_reads_tcp_client_and_port():
    from vpngate_tui import parse_ovpn

    cfg = "client\\nproto tcp-client\\nremote 198.51.100.20 443\\n"
    assert parse_ovpn(cfg) == ("tcp", 443)
