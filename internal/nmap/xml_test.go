package nmap

import (
	"strings"
	"testing"

	"github.com/tejassroot/netscope/internal/oui"
)

const sampleNmapXML = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -O -oX - 192.168.1.10" start="1733730000" version="7.99">
  <host starttime="1733730001" endtime="1733730005">
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.10" addrtype="ipv4"/>
    <address addr="52:54:00:ab:cd:ef" addrtype="mac"/>
    <hostnames>
      <hostname name="gateway.lan" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6p1" method="probed" conf="10">
          <cpe>cpe:/a:openbsd:openssh:9.6p1</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" version="1.24.0" tunnel="ssl" method="probed" conf="10"/>
        <script id="http-title" output="Router Admin"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 6.x" accuracy="98">
        <osclass vendor="Linux" osfamily="Linux" accuracy="98">
          <cpe>cpe:/o:linux:linux_kernel:6</cpe>
        </osclass>
      </osmatch>
    </os>
    <distance value="1"/>
  </host>
  <runstats>
    <finished time="1733730006" elapsed="5.50" exit="success"/>
    <hosts up="1" down="0" total="1"/>
  </runstats>
</nmaprun>`

func TestParseXML(t *testing.T) {
	ouiDB := oui.Load("")
	res, err := ParseXML(strings.NewReader(sampleNmapXML), ouiDB)
	if err != nil {
		t.Fatalf("ParseXML failed: %v", err)
	}
	if res.NmapVersion != "7.99" || res.Summary.HostsUp != 1 || res.Summary.OpenPorts != 2 {
		t.Fatalf("unexpected summary/version: %+v (%s)", res.Summary, res.NmapVersion)
	}
	h := res.Hosts[0]
	if h.IP != "192.168.1.10" || h.Vendor != "QEMU/KVM" || h.OS != "Linux 6.x" {
		t.Fatalf("unexpected parsed host: %+v", h)
	}
	if len(h.Ports) != 2 || h.Ports[1].Tunnel != "ssl" || len(h.Ports[1].Scripts) != 1 {
		t.Fatalf("unexpected parsed ports: %+v", h.Ports)
	}
}

func TestBuildArgsPrivilegesAndSafety(t *testing.T) {
	argsRoot, warnsRoot, err := BuildArgs(Options{
		Targets:     []string{"127.0.0.1"},
		Profile:     "standard",
		OSDetection: true,
		UDP:         true,
	}, true)
	if err != nil {
		t.Fatalf("BuildArgs root failed: %v", err)
	}
	if len(warnsRoot) != 0 {
		t.Fatalf("expected 0 warnings for root, got %v", warnsRoot)
	}
	joined := strings.Join(argsRoot, " ")
	if !strings.Contains(joined, "-sS") || !strings.Contains(joined, "-O") || !strings.Contains(joined, "-sU") {
		t.Fatalf("expected -sS, -O, -sU in root args: %s", joined)
	}

	argsUser, warnsUser, err := BuildArgs(Options{
		Targets:     []string{"127.0.0.1"},
		Profile:     "standard",
		OSDetection: true,
		UDP:         true,
	}, false)
	if err != nil {
		t.Fatalf("BuildArgs non-root failed: %v", err)
	}
	if len(warnsUser) != 2 {
		t.Fatalf("expected 2 privilege warnings for non-root, got %v", warnsUser)
	}
	if !strings.Contains(strings.Join(argsUser, " "), "-sT") {
		t.Fatalf("expected -sT for non-root: %v", argsUser)
	}

	if _, _, err := BuildArgs(Options{
		Targets: []string{"127.0.0.1"},
		Scripts: "default;rm -rf /",
	}, true); err == nil {
		t.Fatal("expected error for unsafe --scripts string")
	}

	argsTiming, _, err := BuildArgs(Options{
		Targets:   []string{"127.0.0.1"},
		Profile:   "quick",
		Timing:    "T2",
		Interface: "eth0",
	}, true)
	if err != nil {
		t.Fatalf("BuildArgs with timing/interface failed: %v", err)
	}
	joinedTiming := strings.Join(argsTiming, " ")
	if !strings.Contains(joinedTiming, "-T2") || !strings.Contains(joinedTiming, "-e eth0") {
		t.Fatalf("expected -T2 and -e eth0 in args: %s", joinedTiming)
	}

	if _, _, err := BuildArgs(Options{
		Targets: []string{"127.0.0.1"},
		Timing:  "T9",
	}, true); err == nil {
		t.Fatal("expected error for invalid timing template T9")
	}

	if _, _, err := BuildArgs(Options{
		Targets:   []string{"127.0.0.1"},
		Interface: "-bad",
	}, true); err == nil {
		t.Fatal("expected error for unsafe interface flag")
	}
}
