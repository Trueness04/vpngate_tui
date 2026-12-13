from vpngate_tui import Server, compute_score, compat_score


def make_server():
    return Server(
        ip="192.0.2.1", host="test", score=0, ping=0, speed=100_000_000,
        country="Test", cc="TT", sessions=10, uptime=0, users=0, traffic=0,
        logtype="", operator="", message="", ovpn="", proto="tcp", port=443,
    )


def test_untested_server_has_no_rank_score():
    s = make_server()
    assert compute_score(s) == 0


def test_open_tcp_port_without_openvpn_or_sstp_handshake_scores_zero_protocol():
    s = make_server()
    s.tested = True
    s.ping_samples = [None] * 5
    s.ovpn_ok = False
    s.sstp_ok = False
    s.l2tp_ok = True
    assert compat_score(s) == 0
    assert compute_score(s) == 0


def test_openvpn_handshake_is_ranked_above_sstp_handshake():
    ovpn = make_server()
    ovpn.tested = True
    ovpn.ovpn_tcp_ok = True
    ovpn.ping_samples = [100, 110, 105, 115, 100]
    sstp = make_server()
    sstp.tested = True
    sstp.sstp_ok = True
    sstp.ping_samples = [100, 110, 105, 115, 100]
    assert compat_score(ovpn) == 100
    assert compat_score(sstp) == 80
    assert compute_score(ovpn) > compute_score(sstp)


def test_real_deep_tunnel_is_top_evidence():
    s = make_server()
    s.tested = True
    s.ovpn_ok = True
    s.ping_samples = [100, 110, 105, 115, 100]
    s.deep_ok = True
    s.deep_mbps = 20
    assert compute_score(s) >= 95



def test_icmp_loss_is_not_reported_when_all_echoes_are_silent():
    s = make_server()
    s.ping_samples = [None, None, None, None, None]
    assert s.loss is None


def test_icmp_loss_is_calculated_only_from_icmp_echoes():
    s = make_server()
    s.ping_samples = [10.0, None, 12.0, None]
    s.ovpn_samples = [None, None, None, None]
    assert s.loss == 50.0
    assert s.lat == 11.0
