// Package nmap executes Nmap scans safely and parses Nmap XML (-oX) output
// conforming to Nmap's official nmap.dtd schema.
package nmap

import (
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tejassroot/netscope/internal/model"
	"github.com/tejassroot/netscope/internal/oui"
)

// XMLRun mirrors the root <nmaprun> XML element from nmap.dtd.
type XMLRun struct {
	XMLName  xml.Name    `xml:"nmaprun"`
	Scanner  string      `xml:"scanner,attr"`
	Args     string      `xml:"args,attr"`
	Start    int64       `xml:"start,attr"`
	StartStr string      `xml:"startstr,attr"`
	Version  string      `xml:"version,attr"`
	ScanInfo []XMLScan   `xml:"scaninfo"`
	Hosts    []XMLHost   `xml:"host"`
	RunStats XMLRunStats `xml:"runstats"`
}

// XMLScan mirrors <scaninfo>.
type XMLScan struct {
	Type        string `xml:"type,attr"`
	Protocol    string `xml:"protocol,attr"`
	NumServices int    `xml:"numservices,attr"`
	Services    string `xml:"services,attr"`
}

// XMLHost mirrors <host>.
type XMLHost struct {
	StartTime  int64         `xml:"starttime,attr"`
	EndTime    int64         `xml:"endtime,attr"`
	Status     XMLStatus     `xml:"status"`
	Addresses  []XMLAddress  `xml:"address"`
	Hostnames  XMLHostnames  `xml:"hostnames"`
	Ports      XMLPorts      `xml:"ports"`
	OS         XMLOS         `xml:"os"`
	Distance   XMLDistance   `xml:"distance"`
	Uptime     XMLUptime     `xml:"uptime"`
	HostScript XMLHostScript `xml:"hostscript"`
}

// XMLStatus mirrors <status>.
type XMLStatus struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

// XMLAddress mirrors <address>.
type XMLAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
	Vendor   string `xml:"vendor,attr"`
}

// XMLHostnames mirrors <hostnames>.
type XMLHostnames struct {
	Items []XMLHostname `xml:"hostname"`
}

// XMLHostname mirrors <hostname>.
type XMLHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

// XMLPorts mirrors <ports>.
type XMLPorts struct {
	Ports []XMLPort `xml:"port"`
}

// XMLPort mirrors <port>.
type XMLPort struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   int         `xml:"portid,attr"`
	State    XMLState    `xml:"state"`
	Service  *XMLService `xml:"service"`
	Scripts  []XMLScript `xml:"script"`
}

// XMLState mirrors <state>.
type XMLState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

// XMLService mirrors <service>.
type XMLService struct {
	Name      string   `xml:"name,attr"`
	Conf      int      `xml:"conf,attr"`
	Method    string   `xml:"method,attr"`
	Version   string   `xml:"version,attr"`
	Product   string   `xml:"product,attr"`
	ExtraInfo string   `xml:"extrainfo,attr"`
	Tunnel    string   `xml:"tunnel,attr"`
	CPEs      []string `xml:"cpe"`
}

// XMLScript mirrors <script>.
type XMLScript struct {
	ID     string `xml:"id,attr"`
	Output string `xml:"output,attr"`
}

// XMLHostScript mirrors <hostscript>.
type XMLHostScript struct {
	Scripts []XMLScript `xml:"script"`
}

// XMLOS mirrors <os>.
type XMLOS struct {
	Matches []XMLOSMatch `xml:"osmatch"`
}

// XMLOSMatch mirrors <osmatch>.
type XMLOSMatch struct {
	Name     string       `xml:"name,attr"`
	Accuracy string       `xml:"accuracy,attr"`
	Classes  []XMLOSClass `xml:"osclass"`
}

// XMLOSClass mirrors <osclass>.
type XMLOSClass struct {
	Vendor   string   `xml:"vendor,attr"`
	OSFamily string   `xml:"osfamily,attr"`
	CPEs     []string `xml:"cpe"`
}

// XMLDistance mirrors <distance>.
type XMLDistance struct {
	Value int `xml:"value,attr"`
}

// XMLUptime mirrors <uptime>.
type XMLUptime struct {
	Seconds int64 `xml:"seconds,attr"`
}

// XMLRunStats mirrors <runstats>.
type XMLRunStats struct {
	Finished XMLFinished    `xml:"finished"`
	Hosts    XMLHostsCounts `xml:"hosts"`
}

// XMLFinished mirrors <finished>.
type XMLFinished struct {
	Time    int64   `xml:"time,attr"`
	Elapsed float64 `xml:"elapsed,attr"`
	Exit    string  `xml:"exit,attr"`
	ErrMsg  string  `xml:"errormsg,attr"`
}

// XMLHostsCounts mirrors <hosts>.
type XMLHostsCounts struct {
	Up    int `xml:"up,attr"`
	Down  int `xml:"down,attr"`
	Total int `xml:"total,attr"`
}

// ParseXML decodes Nmap XML output into a normalized ScanResult.
func ParseXML(r io.Reader, ouiDB *oui.DB) (*model.ScanResult, error) {
	var run XMLRun
	dec := xml.NewDecoder(r)
	if err := dec.Decode(&run); err != nil {
		return nil, fmt.Errorf("decode nmap xml: %w", err)
	}

	if run.RunStats.Finished.Exit == "error" && run.RunStats.Finished.ErrMsg != "" {
		return nil, fmt.Errorf("nmap reported error: %s", run.RunStats.Finished.ErrMsg)
	}

	created := time.Now().UTC()
	if run.Start > 0 {
		created = time.Unix(run.Start, 0).UTC()
	}
	finished := created
	if run.RunStats.Finished.Time > 0 {
		finished = time.Unix(run.RunStats.Finished.Time, 0).UTC()
	}

	res := &model.ScanResult{
		SchemaVersion: model.SchemaVersion,
		CreatedAt:     created,
		FinishedAt:    finished,
		DurationSec:   run.RunStats.Finished.Elapsed,
		Mode:          "nmap",
		Command:       run.Args,
		NmapVersion:   run.Version,
		Hosts:         make([]model.Host, 0, len(run.Hosts)),
	}

	for _, xh := range run.Hosts {
		res.Hosts = append(res.Hosts, convertXMLHost(xh, ouiDB))
	}
	res.Normalize()
	return res, nil
}

// ParseXMLFile opens and parses an Nmap XML file from disk.
func ParseXMLFile(path string, ouiDB *oui.DB) (*model.ScanResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open nmap xml %q: %w", path, err)
	}
	defer f.Close()
	return ParseXML(f, ouiDB)
}

func convertXMLHost(xh XMLHost, ouiDB *oui.DB) model.Host {
	h := model.Host{
		Status:        xh.Status.State,
		StatusReason:  xh.Status.Reason,
		Distance:      xh.Distance.Value,
		UptimeSeconds: xh.Uptime.Seconds,
	}

	for _, addr := range xh.Addresses {
		switch strings.ToLower(addr.AddrType) {
		case "ipv4", "ipv6":
			if h.IP == "" {
				h.IP = addr.Addr
			}
		case "mac":
			h.MAC = oui.FormatMAC(addr.Addr)
			h.Vendor = strings.TrimSpace(addr.Vendor)
			if h.Vendor == "" && ouiDB != nil {
				h.Vendor = ouiDB.Lookup(h.MAC)
			}
		}
	}

	seenHost := make(map[string]struct{})
	for _, hn := range xh.Hostnames.Items {
		name := model.SanitizeText(hn.Name, true)
		if name == "" {
			continue
		}
		if _, ok := seenHost[name]; !ok {
			seenHost[name] = struct{}{}
			h.Hostnames = append(h.Hostnames, model.Hostname{
				Name: name,
				Type: hn.Type,
			})
		}
	}

	for _, xp := range xh.Ports.Ports {
		if xp.PortID < 1 || xp.PortID > 65535 {
			continue
		}
		p := model.Port{
			Number:   uint16(xp.PortID),
			Protocol: xp.Protocol,
			State:    xp.State.State,
			Reason:   xp.State.Reason,
		}
		if xp.Service != nil {
			p.Service = model.SanitizeText(xp.Service.Name, true)
			p.Product = model.SanitizeText(xp.Service.Product, true)
			p.Version = model.SanitizeText(xp.Service.Version, true)
			p.ExtraInfo = model.SanitizeText(xp.Service.ExtraInfo, true)
			p.Tunnel = xp.Service.Tunnel
			p.Method = xp.Service.Method
			p.Confidence = xp.Service.Conf
			p.CPEs = append(p.CPEs, xp.Service.CPEs...)
		}
		for _, xs := range xp.Scripts {
			out := model.SanitizeText(xs.Output, false)
			p.Scripts = append(p.Scripts, model.ScriptResult{
				ID:     xs.ID,
				Output: out,
			})
			if xs.ID == "banner" && p.Banner == "" {
				p.Banner = out
			}
		}
		h.Ports = append(h.Ports, p)
	}

	for _, xs := range xh.HostScript.Scripts {
		h.HostScripts = append(h.HostScripts, model.ScriptResult{
			ID:     xs.ID,
			Output: model.SanitizeText(xs.Output, false),
		})
	}

	for idx, xm := range xh.OS.Matches {
		acc, _ := strconv.Atoi(xm.Accuracy)
		om := model.OSMatch{
			Name:     model.SanitizeText(xm.Name, true),
			Accuracy: acc,
		}
		if len(xm.Classes) > 0 {
			om.Vendor = xm.Classes[0].Vendor
			om.Family = xm.Classes[0].OSFamily
			for _, cls := range xm.Classes {
				om.CPEs = append(om.CPEs, cls.CPEs...)
			}
		}
		if idx == 0 {
			h.OS = om.Name
			h.OSAccuracy = om.Accuracy
		}
		h.OSMatches = append(h.OSMatches, om)
	}

	return h
}
