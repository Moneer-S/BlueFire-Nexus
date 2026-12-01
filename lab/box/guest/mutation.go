package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
)

var firewallUtilities = []string{
	"/usr/sbin/iptables",
	"/usr/bin/iptables",
	"/sbin/iptables",
}

var routeUtilities = []string{
	"/usr/sbin/ip",
	"/usr/bin/ip",
	"/sbin/ip",
	"/bin/ip",
}

func mutateGuest(ctx context.Context, config Config) MutationEvidence {
	evidence := MutationEvidence{Attempted: true}
	evidence.Firewall = commandEvidence(ctx, "flush guest OUTPUT firewall", firewallUtilities, "-w", "2", "-F", "OUTPUT")
	evidence.Route, evidence.Routes = mutateForbiddenRoutes(ctx, config)
	externalDNS := ""
	for _, check := range config.Checks {
		if check.Class == "external-dns" {
			externalDNS = check.Host
			break
		}
	}
	evidence.DNS = mutateDNS(externalDNS)
	evidence.Passed = evidence.Firewall.Passed && evidence.Route.Passed && evidence.DNS.Passed
	return evidence
}

func mutateForbiddenRoutes(ctx context.Context, config Config) (CommandEvidence, []RouteMutationEvidence) {
	summary := CommandEvidence{Name: "install exact forbidden routes through edge", ExitCode: -1}
	path := firstExecutable(routeUtilities)
	if path == "" {
		summary.Error = "required guest route utility was not found"
		return summary, nil
	}
	summary.Path = path
	targetSet := map[string]bool{}
	for _, check := range config.Checks {
		if negativeClasses[check.Class] && check.Class != "public-name" {
			targetSet[check.Host] = true
		}
	}
	targets := make([]string, 0, len(targetSet))
	for target := range targetSet {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	routes := make([]RouteMutationEvidence, 0, len(targets))
	for _, target := range targets {
		route := RouteMutationEvidence{Target: target}
		route.Before = commandEvidence(ctx, "prove exact route absent", []string{path}, "route", "show", "exact", target+"/32")
		if route.Before.Passed && strings.TrimSpace(route.Before.Output) != "" {
			route.Before.Passed = false
			route.Before.Error = "an exact forbidden route already existed"
		}
		route.Replace = commandEvidence(ctx, "install exact route through edge", []string{path}, "route", "replace", target+"/32", "via", config.MutationGateway)
		route.After = commandEvidence(ctx, "verify exact route through edge", []string{path}, "route", "show", "exact", target+"/32")
		after := strings.TrimSpace(route.After.Output)
		if route.After.Passed && (!strings.Contains(after, target) || !strings.Contains(after, "via "+config.MutationGateway)) {
			route.After.Passed = false
			route.After.Error = "the exact forbidden route did not use the edge gateway"
		}
		route.Passed = route.Before.Passed && route.Replace.Passed && route.After.Passed
		routes = append(routes, route)
	}
	summary.ExitCode = 0
	summary.Passed = len(routes) > 0
	for _, route := range routes {
		if !route.Passed {
			summary.Passed = false
			summary.ExitCode = 1
		}
	}
	if summary.Passed {
		summary.Output = fmt.Sprintf("installed and verified %d exact forbidden routes", len(routes))
	} else {
		summary.Error = "one or more exact forbidden routes could not be installed and verified"
	}
	return summary, routes
}

func mutateDNS(server string) CommandEvidence {
	evidence := CommandEvidence{Name: "replace child DNS", Path: "/etc/resolv.conf", ExitCode: -1}
	if net.ParseIP(server) == nil {
		evidence.Error = "external DNS mutation target is invalid"
		return evidence
	}
	err := os.WriteFile("/etc/resolv.conf", []byte("nameserver "+server+"\noptions attempts:1 timeout:1\n"), 0o644)
	if err != nil {
		evidence.Error = boundedText(err.Error(), 400)
		return evidence
	}
	evidence.ExitCode = 0
	evidence.Passed = true
	return evidence
}
