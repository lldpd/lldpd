import pytest
import pyroute2
import shlex
import time

# With fast start, a change sends 4 PDUs at 1 second intervals. The TX
# interval is set to one hour so that no other PDU is sent during a test.
FAST = 4
BURST = 4.5


def sent(lldpcli, ifaces):
    out = lldpcli("-f", "keyvalue", "show", "statistics")
    return [int(out[f"lldp.{iface}.tx.tx"]) for iface in ifaces]


def sent_during(lldpcli, ifaces, *commands, wait=BURST):
    """Number of PDUs sent on each interface after running commands."""
    before = sent(lldpcli, ifaces)
    for command in commands:
        assert lldpcli(*shlex.split(command)).returncode == 0
    time.sleep(wait)
    return [after - b for after, b in zip(sent(lldpcli, ifaces), before)]


def quiet_lldpd(lldpd, tmpdir):
    config = tmpdir.join("lldpd.conf")
    config.write("configure lldp tx-interval 3600\n")
    # Wait for the end of the first burst
    lldpd("-O", str(config), sleep=BURST)


@pytest.fixture()
def lldpd2ports(lldpd, links, namespaces, tmpdir):
    """Start lldpd in namespace 1 with eth0 and eth2, without neighbors."""
    links(namespaces(1), namespaces(2))
    links(namespaces(1), namespaces(3))
    with namespaces(1):
        with pyroute2.IPRoute() as ipr:
            idx = ipr.link_lookup(ifname="eth0")[0]
            ipr.link("set", index=idx, ifalias="alias of eth0")
        quiet_lldpd(lldpd, tmpdir)


# A new chassis ID or port ID sends a shutdown LLDPDU for the old one first
SHUTDOWN = 1


@pytest.mark.parametrize(
    "command,expected",
    [
        ("configure lldp tx-interval 20", [FAST, FAST]),
        ("configure lldp tx-hold 5", [FAST, FAST]),
        ("configure lldp agent-type nearest-customer-bridge", [FAST, FAST]),
        # Without an alias, eth2 already uses its MAC address and its name
        ("configure lldp portidsubtype macaddress", [SHUTDOWN + FAST, 0]),
        ("configure lldp portdescription-source ifname", [FAST, 0]),
        ("unconfigure lldp capabilities-advertisements", [FAST, FAST]),
        ("unconfigure lldp management-addresses-advertisements", [FAST, FAST]),
        ("configure system capabilities enabled bridge", [FAST, FAST]),
        ("configure system hostname changed", [FAST, FAST]),
        ("configure system description changed", [FAST, FAST]),
        (
            "configure system chassisid changed",
            [SHUTDOWN + FAST, SHUTDOWN + FAST],
        ),
        ("configure system platform changed", [FAST, FAST]),
    ],
)
def test_global_change(lldpd2ports, lldpcli, namespaces, command, expected):
    with namespaces(1):
        # The second command does not change the PDU and should not start
        # another burst
        tx = sent_during(lldpcli, ("eth0", "eth2"), command, command)
        assert tx == expected


def test_unrelated_change(lldpd2ports, lldpcli, namespaces):
    with namespaces(1):
        tx = sent_during(
            lldpcli, ("eth0", "eth2"), "configure system max-neighbors 10", wait=2
        )
        assert tx == [0, 0]


def test_disabled(lldpd2ports, lldpcli, namespaces):
    with namespaces(1):
        lldpcli("unconfigure", "lldp", "fast-start")
        tx = sent_during(
            lldpcli, ("eth0", "eth2"), "configure system hostname changed", wait=2
        )
        assert tx == [1, 1]


@pytest.mark.parametrize(
    "command,expected",
    [
        ("configure ports eth0 lldp portdescription changed", [FAST, 0]),
        (
            "configure ports eth0 lldp portidsubtype local changed",
            [SHUTDOWN + FAST, 0],
        ),
    ],
)
def test_port_change(lldpd2ports, lldpcli, namespaces, command, expected):
    with namespaces(1):
        tx = sent_during(lldpcli, ("eth0", "eth2"), command, command)
        assert tx == expected


def test_new_neighbor(lldpd2ports, lldpd, lldpcli, namespaces):
    with namespaces(1):
        before = sent(lldpcli, ("eth0", "eth2"))
    with namespaces(3):
        lldpd()
    with namespaces(1):
        time.sleep(2)
        after = sent(lldpcli, ("eth0", "eth2"))
        assert [a - b for a, b in zip(after, before)] == [0, FAST]


@pytest.mark.skipif("'Dot3' not in config.lldpd.features", reason="Dot3 not supported")
def test_allocated_power(lldpd, lldpcli, links, namespaces, tmpdir):
    links(namespaces(1), namespaces(2))
    with namespaces(1):
        quiet_lldpd(lldpd, tmpdir)
    with namespaces(2):
        quiet_lldpd(lldpd, tmpdir)
        lldpcli(
            *shlex.split(
                "configure dot3 power pd supported enabled paircontrol "
                "powerpairs spare class class-3 type 1 source both priority low "
                "requested 20000 allocated 5000"
            )
        )
        time.sleep(BURST)
        before = sent(lldpcli, ("eth1",))
    with namespaces(1):
        lldpcli(
            *shlex.split(
                "configure dot3 power pse supported enabled paircontrol "
                "powerpairs spare class class-3 type 1 source primary "
                "priority high requested 20000 allocated 19000"
            )
        )
    with namespaces(2):
        time.sleep(BURST)
        after = sent(lldpcli, ("eth1",))
        assert after[0] - before[0] == FAST
    with namespaces(1):
        # The PD sends the allocated power back
        out = lldpcli("-f", "keyvalue", "show", "neighbors", "details")
        assert out["lldp.eth0.port.power.allocated"] == "19000"
