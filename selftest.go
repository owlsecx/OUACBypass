package main

import (
	"encoding/json"
	"fmt"
)

// ---- OWL house help content + self-test ----
var owlHelpAbout = []string{
	"OUACBypass is an offline reference catalog and config auditor for Windows UAC (User Account Control) bypass techniques. It documents the well-known primitives — fodhelper / ComputerDefaults (ms-settings), eventvwr / mmc (mscfile), SilentCleanup (windir), auto-elevate manifests — and maps each to MITRE ATT&CK.",
	"Given a captured config (registry export, whoami, manifest or similar text), it scans for the registry keys and settings that enable those bypasses — EnableLUA=0, weak ConsentPromptBehaviorAdmin, FilterAdministratorToken off, windir overrides — and grades the exposure. It reads files only; it never changes a live system.",
}
var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Start with [1] DEMO for a synthetic walkthrough, [2] Analyze to scan a captured config, or [3] Reference catalog to study the techniques. [H] opens this help, [0] or q quits.",
	"Everything is also available from the command line: --input FILE --format txt|md|json|csv|sarif --output FILE. See page 2.",
}
var owlHelpMenu = []owlHelpItem{
	{"1", "Run DEMO: analyse a built-in synthetic config so you can see the findings and grading."},
	{"2", "Analyze an input file: scan a captured registry/config export for UAC-bypass indicators."},
	{"3", "Reference catalog: the UAC-bypass techniques OUACBypass knows about, with ATT&CK IDs and hardening."},
	{"*", "View / Export last result: review or write the most recent analysis as txt/md/json/csv/sarif."},
	{"*", "HOW TO USE / About: the usage screen and the MITRE ATT&CK mapping."},
}
var owlHelpTips = []owlHelpItem{
	{"*", "This is a defensive auditor: it flags the registry state that ENABLES a bypass so you can harden it, not a tool that performs one."},
	{"*", "EnableLUA=0 is graded CRITICAL — UAC is effectively off. Set it back to 1 with ConsentPromptBehaviorAdmin=2."},
	{"*", "Export a target's HKLM\\...\\System policies and HKCU Classes keys to a text file, then analyse it here."},
	{"*", "Run --selftest to confirm the config scanner, grader and all five export formats."},
}

func runSelfTest() int {
	banner()
	header("Self-Test — UAC config scanner / grader / export")
	pass, fail := 0, 0
	check := func(name string, cond bool) {
		if cond {
			pass++
			fmt.Println("  " + col("[✔] ", GRN) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R) + col(name, W))
		}
	}

	// Demo pipeline.
	res := domainDemoResult()
	finalize(&res)
	check("demo result has findings", len(res.Findings) > 0)
	check("demo result graded", res.Grade != "")

	// Scan a synthetic config with known bypass indicators.
	sample := "EnableLUA=0\r\n" +
		"ConsentPromptBehaviorAdmin=0\r\n" +
		"HKCU\\Software\\Classes\\ms-settings\\Shell\\Open\\command\r\n" +
		"SilentCleanup task enabled\r\n"
	ar := scanUACConfig(sample, "selftest")
	finalize(&ar)
	check("scanUACConfig finds indicators", len(ar.Findings) >= 3)
	hasCrit := false
	for _, f := range ar.Findings {
		if f.Severity == SevCrit {
			hasCrit = true
		}
	}
	check("EnableLUA=0 raises CRITICAL", hasCrit)

	// Clean config yields no high findings.
	clean := scanUACConfig("EnableLUA=1\r\nConsentPromptBehaviorAdmin=2\r\n", "clean")
	highs := 0
	for _, f := range clean.Findings {
		if f.Severity == SevHigh || f.Severity == SevCrit {
			highs++
		}
	}
	check("hardened config has no HIGH/CRITICAL", highs == 0)

	// Export round-trip.
	check("exportTXT non-empty", len(exportTXT(&ar)) > 0)
	check("exportMD non-empty", len(exportMD(&ar)) > 0)
	check("exportCSV non-empty", len(exportCSV(&ar)) > 0)
	check("exportSARIF non-empty", len(exportSARIF(&ar)) > 0)
	var v interface{}
	check("exportJSON is valid JSON", json.Unmarshal([]byte(exportJSON(&ar)), &v) == nil)

	check("reference catalog non-empty", len(domainCatalogSections()) > 0)

	fmt.Println()
	rule()
	if fail == 0 {
		okMsg(fmt.Sprintf("ALL %d CHECKS PASSED", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d FAILED", pass, fail))
	return 1
}
