package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ============================================================================
//  DOMAIN ENGINE — OUACBypass : UAC Bypass Technique Catalog + Config Scanner
//  Catalogs auto-elevate / mock-dir / COM / registry UAC bypass techniques and
//  scans offline Windows config exports for exposure.  MITRE T1548.002
// ============================================================================

var MITRE_PRIMARY = "T1548.002"
var MITRE_TAGS = []string{"T1548", "T1548.002", "T1546.015", "T1112", "T1218", "TA0004", "TA0005"}

func domainSummary() string {
	return "OUACBypass is an offline catalog and configuration scanner for Windows User " +
		"Account Control bypass techniques. It documents auto-elevate binaries, mock " +
		"directories, COM interface abuses, registry hijacks and environment-variable " +
		"tricks with detection guidance, and scans exported registry / autostart / " +
		"AppInfo policy data for exposure indicators. Analysis only — it does not " +
		"execute bypasses against live hosts."
}

type uacTech struct {
	ID         string
	Name       string
	Method     string // autoelevate | com | registry | env | mockdir | dllhijack | other
	Severity   string
	WinVer     string
	Binary     string
	Summary    string
	Detection  string
	Mitigation string
	Mitre      []string
}

var uacCatalog = []uacTech{
	{"UAC-FODHELPER", "fodhelper.exe Registry Hijack", "registry", SevHigh, "Win10+", "fodhelper.exe",
		"fodhelper.exe is auto-elevated; hijacking HKCU\\Software\\Classes\\ms-settings\\Shell\\Open\\command runs attacker code elevated.",
		"Sysmon/ETW: fodhelper.exe spawning unusual children; registry set on ms-settings\\Shell\\Open\\command.",
		"BePUIAccessApps / EnableLUA; monitor the ms-settings registry key; remove unused auto-elevate binaries.",
		[]string{"T1548.002", "T1546.015"}},
	{"UAC-EVENTVWR", "eventvwr.exe MSC Hijack", "registry", SevHigh, "Win7-Win10", "eventvwr.exe",
		"eventvwr.exe (auto-elevate) launches mmc with eventvwr.msc; hijack HKCU\\Software\\Classes\\mscfile\\shell\\open\\command.",
		"eventvwr.exe → cmd/powershell child; mscfile registry modification.",
		"Patched in later Win10; still audit mscfile association and auto-elevate usage.",
		[]string{"T1548.002", "T1546.015"}},
	{"UAC-SDCLT", "sdclt.exe IsolatedCommand", "registry", SevHigh, string("Win10"), "sdclt.exe",
		"sdclt.exe /KickOffElev reads HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\App Paths / IsolatedCommand.",
		"sdclt with unusual args; App Paths registry writes under HKCU.",
		"Block sdclt from non-admin contexts; monitor App Paths writes.",
		[]string{"T1548.002"}},
	{"UAC-COMPMGMT", "CompMgmtLauncher / MMC", "registry", SevMed, "Win7+", "CompMgmtLauncher.exe",
		"Computer Management launcher is auto-elevated; similar mscfile / COM hijacks apply.",
		"CompMgmtLauncher spawning shells; mscfile association changes.",
		"Constrain auto-elevate; prefer AlwaysNotify UAC.",
		[]string{"T1548.002"}},
	{"UAC-SLUI", "slui.exe File Association", "registry", SevHigh, "Win10", "slui.exe",
		"Windows Activation UI (slui.exe) is auto-elevated; hijack HKCU file-assoc for the launched handler.",
		"slui.exe child processes; HKCU\\Software\\Classes changes near activation UI use.",
		"Patch level + registry monitoring of Classes keys under HKCU.",
		[]string{"T1548.002", "T1546.015"}},
	{"UAC-WSRESET", "WSReset.exe", "registry", SevHigh, "Win10", "WSReset.exe",
		"Store reset tool auto-elevates; hijack ms-windows-store\\Shell\\Open\\command under HKCU.",
		"WSReset.exe → cmd; registry writes to ms-windows-store association.",
		"Monitor that Classes key; restrict AppLocker/WDAC for WSReset if unused.",
		[]string{"T1548.002"}},
	{"UAC-CMSTPLUA", "ICMLuaUtil elevated COM", "com", SevCrit, "Win7+", "dllhost.exe / cmstplua",
		"The CMSTPLUA COM elevation moniker launches ICMLuaUtil in a high-integrity host; ShellExec runs elevated.",
		"dllhost.exe hosting CMSTPLUA CLSID; unusual ShellExec from that host.",
		"UAC Always Notify; remove unused elevation COM classes where possible; EDR on elevation moniker use.",
		[]string{"T1548.002"}},
	{"UAC-COLORDATA", "ColorDataProxy COM", "com", SevHigh, "Win10", "ColorAdapterClient / dllhost",
		"ICMColorData / ColorDataProxy COM interface LaunchApplication method runs elevated.",
		"COM calls to ColorDataProxy from medium IL processes.",
		"Monitor elevation COM interfaces; WDAC policies.",
		[]string{"T1548.002"}},
	{"UAC-EDITIONUPGRADE", "EditionUpgradeManager COM", "com", SevHigh, "Win10", "dllhost.exe",
		"IEditionUpgradeManager::ChangeProductKey / ElevateWindow handles elevation abuse.",
		"COM elevation via EditionUpgradeManager CLSID.",
		"Patch + COM telemetry.",
		[]string{"T1548.002"}},
	{"UAC-MOCKDIR", "Trusted Directory Mock (winsxs)", "mockdir", SevHigh, "Win7+", "various auto-elevate",
		"Create a mock 'C:\\Windows \\System32' (trailing space) or similar; copy an auto-elevate binary + malicious DLL; WinSxS/DLL search loads the attacker DLL elevated.",
		"Directory names with trailing spaces/dots; auto-elevate binary loading DLLs from non-system paths.",
		"Kernel/OS patches for trailing-space paths; monitor creation of lookalike Windows dirs.",
		[]string{"T1548.002", "T1574.001"}},
	{"UAC-ENV-SYSTEMROOT", "SYSTEMROOT Environment Hijack", "env", SevHigh, "Win7-early Win10", "taskmgr / others",
		"Some auto-elevate binaries trusted %SYSTEMROOT%; a user-writable SYSTEMROOT led to elevated DLL/exe load (patched).",
		"Unusual SYSTEMROOT values in process environment blocks of elevated processes.",
		"Keep OS patched; deny user control of SYSTEMROOT.",
		[]string{"T1548.002", "T1574"}},
	{"UAC-DLL-HIJACK", "Auto-elevate DLL search-order", "dllhijack", SevHigh, "various", "various",
		"Auto-elevate apps that load DLLs insecurely from CWD or user-writable paths elevate the hijacker's code.",
		"DLL loads from non-System32 paths into auto-elevate processes; Sysmon ImageLoaded.",
		"SafeDLLSearchMode; remove CWD from search; WDAC.",
		[]string{"T1548.002", "T1574.001"}},
	{"UAC-TOKEN-DUP", "Token Duplication / UIAccess", "other", SevMed, "Win7+", "n/a",
		"UIAccess or elevated token duplication tricks (where integrity checks are weak) can yield elevated rights.",
		"DuplicateHandle / ImpersonateLoggedOnUser from medium IL into elevated tokens.",
		"AlwaysNotify; restrict UIAccess; monitor token APIs.",
		[]string{"T1548.002", "T1134"}},
	{"UAC-SILENTCLEANUP", "SilentCleanup scheduled task", "other", SevHigh, "Win8+", "cleanmgr / DiskCleanup",
		"SilentCleanup task runs with highest privileges and honors user-writable environment variables (windir), enabling elevated code.",
		"schtasks SilentCleanup invocation; windir env override; cleanmgr children.",
		"Lock down the task / harden env; EDR on windir overrides.",
		[]string{"T1548.002", "T1053.005"}},
	{"UAC-COMPUTERDEFAULTS", "ComputerDefaults.exe", "registry", SevHigh, "Win10+", "ComputerDefaults.exe",
		"Auto-elevate binary reading ms-settings\\Shell\\Open\\command (same family as fodhelper).",
		"ComputerDefaults.exe → unusual child; ms-settings registry writes.",
		"Same controls as fodhelper.",
		[]string{"T1548.002", "T1546.015"}},
	{"UAC-MMCDDE", "MMC DDE / .msc", "other", SevMed, "Win7+", "mmc.exe",
		"Crafted .msc / DDE can chain into elevated mmc contexts when auto-elevate components are involved.",
		"mmc.exe launching with untrusted .msc; DDE traffic.",
		"Block untrusted .msc; AppLocker.",
		[]string{"T1548.002", "T1170"}},
	{"UAC-PERFMON", "perfmon.exe / MMC", "registry", SevMed, "Win7+", "perfmon.exe",
		"Performance Monitor auto-elevates via MMC; association hijacks apply.",
		"perfmon → shell; Classes hijacks.",
		"Registry monitoring + reduce auto-elevate set.",
		[]string{"T1548.002"}},
	{"UAC-SYSREP", "SystemReset / Sysprep abuse", "other", SevMed, "Win7-8", "sysprep.exe",
		"Historic DLL hijacks (cryptbase/dwmapi/etc.) against auto-elevate sysprep.",
		"sysprep loading unexpected DLLs.",
		"Patched on modern OS; keep updated.",
		[]string{"T1548.002", "T1574.001"}},
	{"UAC-CLICONFG", "cliconfg.exe DLL", "dllhijack", SevMed, "Win7", "cliconfg.exe",
		"SQL Server Client Network Utility auto-elevates and was DLL-hijackable.",
		"cliconfg loading NTWDBLIB from CWD.",
		"Remove unused tools; patch.",
		[]string{"T1548.002", "T1574.001"}},
	{"UAC-INETMGR", "InetMgr.exe (IIS)", "dllhijack", SevMed, "Win with IIS", "InetMgr.exe",
		"IIS Manager auto-elevates; DLL search-order issues historically abused.",
		"InetMgr unexpected DLL loads.",
		"Install only when needed; WDAC.",
		[]string{"T1548.002"}},
}

func lookupUAC(idOrName string) *uacTech {
	q := strings.ToLower(strings.TrimSpace(idOrName))
	for i := range allUAC() {
		t := &allUAC()[i]
		if strings.ToLower(t.ID) == q || strings.Contains(strings.ToLower(t.Name), q) ||
			strings.Contains(strings.ToLower(t.Binary), q) {
			return t
		}
	}
	return nil
}

// Scan offline config exports (reg / txt) for exposure indicators.
func scanUACConfig(text, target string) AnalysisResult {
	res := AnalysisResult{Target: target, Tool: APPNAME, Stats: map[string]string{}}
	var findings []Finding
	n := 0
	checks := []struct {
		id, sev, title, detail, rem string
		re                          *regexp.Regexp
		mitre                       []string
	}{
		{"UAC-CFG-MSSETTINGS", SevHigh, "ms-settings Shell\\Open\\command present",
			"HKCU ms-settings association is the fodhelper/ComputerDefaults hijack surface.",
			"Clear the key; alert on writes to Software\\Classes\\ms-settings.",
			regexp.MustCompile(`(?i)ms-settings\\Shell\\Open\\command`), []string{"T1548.002", "T1546.015"}},
		{"UAC-CFG-MSCFILE", SevHigh, "mscfile shell\\open\\command hijack surface",
			"eventvwr / mmc association hijack indicator.",
			"Reset mscfile association; monitor Classes\\mscfile.",
			regexp.MustCompile(`(?i)mscfile\\shell\\open\\command`), []string{"T1548.002"}},
		{"UAC-CFG-ENABLELUA-0", SevCrit, "EnableLUA disabled (UAC off)",
			"ConsentPromptBehavior / EnableLUA=0 means UAC is effectively off.",
			"Set EnableLUA=1 and ConsentPromptBehaviorAdmin=2 (Always Notify).",
			regexp.MustCompile(`(?i)EnableLUA\s*[:=]\s*0\b`), []string{"T1548.002"}},
		{"UAC-CFG-CONSENT-0", SevHigh, "ConsentPromptBehaviorAdmin=0 (elevate without prompt)",
			"Admin approval mode will auto-elevate without consent.",
			"Set ConsentPromptBehaviorAdmin to 2 (Always Notify).",
			regexp.MustCompile(`(?i)ConsentPromptBehaviorAdmin\s*[:=]\s*0\b`), []string{"T1548.002"}},
		{"UAC-CFG-PROMPT-1", SevMed, "ConsentPromptBehaviorAdmin=1 (prompt on secure desktop off variant)",
			"Weaker prompt posture than Always Notify.",
			"Prefer value 2.",
			regexp.MustCompile(`(?i)ConsentPromptBehaviorAdmin\s*[:=]\s*1\b`), []string{"T1548.002"}},
		{"UAC-CFG-FILTERADMIN-0", SevHigh, "FilterAdministratorToken disabled",
			"Built-in Administrator runs at high IL without filtering.",
			"Enable FilterAdministratorToken.",
			regexp.MustCompile(`(?i)FilterAdministratorToken\s*[:=]\s*0\b`), []string{"T1548.002"}},
		{"UAC-CFG-VIRTUAL-0", SevLow, "EnableVirtualization disabled",
			"File/registry virtualization off for legacy apps (posture signal).",
			"Usually leave enabled unless app-compat requires otherwise.",
			regexp.MustCompile(`(?i)EnableVirtualization\s*[:=]\s*0\b`), []string{"T1548.002"}},
		{"UAC-CFG-WINDIR", SevHigh, "windir / SYSTEMROOT override",
			"User-controlled windir enables SilentCleanup / env-based elevation.",
			"Ensure windir and SYSTEMROOT are not user-writable overrides.",
			regexp.MustCompile(`(?i)(windir|SYSTEMROOT)\s*[:=]\s*[A-Z]:\\Users\\`), []string{"T1548.002", "T1574"}},
		{"UAC-CFG-AUTOELEV", SevMed, "autoElevate manifest reference in export",
			"Presence of autoElevate true in captured manifests — inventory these binaries.",
			"Reduce the set of auto-elevate apps via WDAC/AppLocker where unused.",
			regexp.MustCompile(`(?i)autoElevate\s*>?\s*true|<autoElevate>true`), []string{"T1548.002"}},
		{"UAC-CFG-SILENTCLEANUP", SevHigh, "SilentCleanup task referenced",
			"SilentCleanup is a known UAC bypass vehicle via windir.",
			"Audit the scheduled task ACLs and windir integrity.",
			regexp.MustCompile(`(?i)SilentCleanup`), []string{"T1548.002", "T1053.005"}},
	}
	for _, c := range checks {
		if c.re.MatchString(text) {
			n++
			ev := c.re.FindString(text)
			findings = append(findings, Finding{
				ID: fmt.Sprintf("%s-%03d", c.id, n), Title: c.title, Severity: c.sev,
				Category: "config", Detail: c.detail, Evidence: ev, Remediation: c.rem,
				Mitre: c.mitre, Score: sevWeight(c.sev),
			})
		}
	}
	// also flag any technique binary mentioned
	for _, t := range allUAC() {
		if t.Binary != "" && t.Binary != "n/a" && t.Binary != "various" && t.Binary != "various auto-elevate" {
			if contains(text, t.Binary) {
				findings = append(findings, Finding{
					ID: "UAC-BIN-" + t.ID, Title: "Auto-elevate / bypass binary present: " + t.Binary,
					Severity: SevInfo, Category: "inventory", Detail: t.Name + " — " + t.Summary,
					Evidence: t.Binary, Remediation: t.Mitigation, Mitre: t.Mitre, Score: 1,
				})
			}
		}
	}
	res.Findings = findings
	res.Stats["techniques_cataloged"] = strconv.Itoa(len(uacCatalog))
	res.Stats["config_hits"] = strconv.Itoa(n)
	res.Stats["bytes"] = strconv.Itoa(len(text))
	res.Grade = gradeFromFindings(findings)
	return res
}

func domainAnalyze(path string) (AnalysisResult, error) {
	text, err := readFileString(path)
	if err != nil {
		return AnalysisResult{}, err
	}
	return scanUACConfig(text, baseName(path)), nil
}

func domainDemoResult() AnalysisResult {
	demo := strings.Join([]string{
		`Windows Registry Editor Version 5.00`,
		`[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System]`,
		`"EnableLUA"=dword:00000000`,
		`"ConsentPromptBehaviorAdmin"=dword:00000000`,
		`"FilterAdministratorToken"=dword:00000000`,
		`[HKEY_CURRENT_USER\Software\Classes\ms-settings\Shell\Open\command]`,
		`@="cmd.exe"`,
		`"DelegateExecute"="|"`,
		`windir=C:\Users\bob\AppData\Local\Temp`,
		`TaskName=SilentCleanup`,
	}, "\n")
	res := scanUACConfig(demo, "demo-uac.reg")
	res.Notes = append(res.Notes, "Demo parses a synthetic .reg export; no live host was modified.")
	return res
}

func domainHowtoSteps() []string {
	return []string{
		"Export the target's UAC-related registry (Policies\\System) and HKCU\\Software\\Classes.",
		"Also capture scheduled tasks (SilentCleanup) and process inventories of auto-elevate binaries.",
		"Run OUACBypass --input export.reg (or use the TUI Analyze option).",
		"Review findings: disabled UAC, weak consent prompts, hijackable Classes keys, env overrides.",
		"Consult the technique catalog for detection and mitigation per bypass family.",
		"Export a graded SARIF/JSON report for the engagement.",
	}
}

func domainRequirements() []string {
	return []string{
		"Offline exports: .reg / .txt of Policies\\System, HKCU Classes, schtasks, optionally manifests.",
		"No admin rights needed to run OUACBypass itself.",
		"Authorization to assess the Windows host's UAC posture.",
	}
}

func domainHowtoNotes() []Section {
	return []Section{
		{Title: "OPERATOR NOTES", Lines: ouacbypassRefNotes()},
		{Title: "TECHNIQUE FAMILIES", Lines: []string{
			"registry  — Classes / App Paths hijacks (fodhelper, eventvwr, sdclt, WSReset…)",
			"com       — elevation monikers (CMSTPLUA, ColorDataProxy…)",
			"mockdir   — trusted-path lookalikes with trailing space/dot",
			"env       — SYSTEMROOT / windir overrides (SilentCleanup)",
			"dllhijack — search-order hijacks of auto-elevate apps",
		}},
		{Title: "HARDENING TARGETS", Lines: []string{
			"EnableLUA=1 ; ConsentPromptBehaviorAdmin=2 ; FilterAdministratorToken=1",
			"Always Notify; WDAC/AppLocker to constrain auto-elevate binaries;",
			"Monitor HKCU\\Software\\Classes\\ms-settings and mscfile.",
		}},
	}
}

func domainCatalogSections() []Section {
	by := map[string][]string{}
	for _, t := range allUAC() {
		by[t.Method] = append(by[t.Method], fmt.Sprintf("%-18s [%-8s] %s — %s", t.ID, t.Severity, t.Name, t.Binary))
	}
	var secs []Section
	for _, m := range []string{"registry", "com", "mockdir", "env", "dllhijack", "other"} {
		if lines, ok := by[m]; ok {
			secs = append(secs, Section{Title: "METHOD: " + strings.ToUpper(m), Lines: lines})
		}
	}
	secs = append(secs, sigmaSection())
	return secs
}

func domainMenuItems() []MenuItem {
	return []MenuItem{
		{Label: "Lookup a UAC bypass technique", Action: actionUACLookup},
		{Label: "List auto-elevate binaries", Action: actionAutoElev},
		{Label: "Hardening checklist", Action: actionUACHarden},
	}
}

func actionUACLookup() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  TECHNIQUE LOOKUP", B+CY))
	fmt.Println()
	q := prompt("id / name / binary")
	t := lookupUAC(q)
	if t == nil {
		warnMsg("not found")
		pause()
		return
	}
	okMsg(t.ID + " — " + t.Name)
	fmt.Println("   " + col("method   : ", GY) + col(t.Method, W))
	fmt.Println("   " + col("severity : ", GY) + col(t.Severity, sevColor(t.Severity)))
	fmt.Println("   " + col("windows  : ", GY) + col(t.WinVer, W))
	fmt.Println("   " + col("binary   : ", GY) + col(t.Binary, W))
	for _, ln := range wrap(t.Summary, 60) {
		fmt.Println("   " + col(ln, W))
	}
	fmt.Println("   " + col("detect   : ", GY) + col(t.Detection, YLW))
	fmt.Println("   " + col("mitigate : ", GY) + col(t.Mitigation, GRN))
	fmt.Println("   " + col("mitre    : ", GY) + col(strings.Join(t.Mitre, ", "), R))
	pause()
}

func actionAutoElev() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  AUTO-ELEVATE / BYPASS BINARIES", B+CY))
	fmt.Println()
	seen := map[string]bool{}
	var rows [][]string
	for _, t := range allUAC() {
		if t.Binary == "" || t.Binary == "n/a" || seen[t.Binary] {
			continue
		}
		seen[t.Binary] = true
		rows = append(rows, []string{t.Binary, t.Method, t.Severity, t.ID})
	}
	table([]string{"BINARY", "METHOD", "SEV", "ID"}, rows)
	pause()
}

func actionUACHarden() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  HARDENING CHECKLIST", B+CY))
	fmt.Println()
	renderSections([]Section{{Title: "UAC HARDENING", Lines: []string{
		"1. EnableLUA = 1",
		"2. ConsentPromptBehaviorAdmin = 2 (Always Notify)",
		"3. ConsentPromptBehaviorUser = 0 (deny elevation for standard users)",
		"4. FilterAdministratorToken = 1",
		"5. PromptOnSecureDesktop = 1",
		"6. Deploy WDAC/AppLocker — block unused auto-elevate binaries",
		"7. Alert on writes to HKCU\\Software\\Classes\\ms-settings and mscfile",
		"8. Alert on windir / SYSTEMROOT overrides in user environments",
		"9. Audit SilentCleanup scheduled task ACLs",
		"10. Keep Windows fully patched (mock-dir / env hijack fixes)",
	}}})
	pause()
}

var uacExtra = []uacTech{
	{"UAC-DCCW", "dccw.exe / Color Management", "dllhijack", SevMed, "Win7+", "dccw.exe",
		"Display Color Calibration auto-elevates; historic GDI DLL hijacks.",
		"dccw loading unexpected DLLs from CWD.", "Remove unused; WDAC.", []string{"T1548.002"}},
	{"UAC-BITLOCKERWIZ", "BitLocker Wizard FJ", "other", SevMed, "Win10", "BitLockerWizardElev.exe",
		"Auto-elevate BitLocker wizard abused via fileless / reg tricks in research.",
		"BitLockerWizardElev unusual children.", "Monitor + constrain.", []string{"T1548.002"}},
	{"UAC-PKGMANAGER", "PkgMgr / Dism hijack family", "dllhijack", SevMed, "Win7", "pkgmgr.exe",
		"Package Manager auto-elevates and historically loaded hijackable DLLs.",
		"pkgmgr unexpected ImageLoaded events.", "Keep patched; AppLocker.", []string{"T1548.002"}},
	{"UAC-WINSAT", "WinSAT DLL hijack", "dllhijack", SevMed, "Win7", "WinSAT.exe",
		"Windows System Assessment Tool auto-elevates; DLL hijack via path.",
		"WinSAT loading from non-system paths.", "Patched; inventory still useful.", []string{"T1548.002", "T1574.001"}},
	{"UAC-MIGWIZ", "migwiz / GUP", "dllhijack", SevLow, "Win7", "migwiz.exe",
		"Legacy migration wizard auto-elevate DLL issues.",
		"migwiz ImageLoaded anomalies.", "Remove legacy tools.", []string{"T1548.002"}},
}

func allUAC() []uacTech { return append(append([]uacTech{}, uacCatalog...), uacExtra...) }

var uacSigmaHints = []string{
	"Alert: Image=fodhelper.exe AND ParentImage NOT IN (trusted) AND CommandLine contains unusual args",
	"Alert: Registry set Key ends with ms-settings\\Shell\\Open\\command",
	"Alert: Registry set Key ends with mscfile\\shell\\open\\command",
	"Alert: Image=dllhost.exe CommandLine contains CMSTPLUA CLSID {3E5FC7F9-9A51-4367-9063-A120244FBEC7}",
	"Alert: Environment windir set under User hive to a path under %USERPROFILE%",
	"Alert: Task Scheduler SilentCleanup executed AND recent windir change",
	"Alert: Process integrity High AND Parent integrity Medium AND Parent NOT consent.exe",
	"Alert: EnableLUA registry value changed to 0",
}

func sigmaSection() Section { return Section{Title: "DETECTION HINTS (SIEM)", Lines: uacSigmaHints} }

func ouacbypassRefNotes() []string {
	return []string{
		"Authorized testing only — do not bypass UAC/escape containers outside of scope.",
		"Prefer detection engineering: convert catalog entries into SIEM/EDR analytics.",
		"Re-test after patches; many historic techniques are version-specific.",
		"Combine with least-privilege hardening checklists shipped in this tool.",
		"Export SARIF into the engagement's vulnerability management pipeline.",
		"Keep offline copies of configs; avoid live probing of production control planes.",
		"Document residual risk when a bypass/escape vector cannot be fully removed.",
		"Cross-reference MITRE ATT&CK technique pages for detection data sources.",
		"For containers: admission controllers beat after-the-fact scanning alone.",
		"For UAC: Always Notify + WDAC is stronger than hunting individual hijacks.",
		"Validate findings with a lab reproduction before filing critical risk.",
		"Track OS build numbers alongside each technique's affected range.",
		"Treat docker.sock and privileged as equivalent to host root compromise.",
		"Token/COM elevation monikers deserve the same scrutiny as registry hijacks.",
		"Schedule periodic re-scans; config drift re-introduces escape surfaces.",
	}
}

func initOUACBypassNotes() {
	// referenced by howto notes expansion
	_ = ouacbypassRefNotes
}
