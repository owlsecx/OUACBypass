package main


const APPNAME = "OUACBypass"
const TAGLINE = "UAC Bypass Technique Catalog"
const VERSION = "1.0.0"
const CATEGORY = "OAttack"

const BANNER = `
 ██████╗ ██╗   ██╗ █████╗  ██████╗ ██████╗ ██╗   ██╗██████╗  █████╗  ███████╗ ███████╗
██╔═══██╗██║   ██║██╔══██╗██╔════╝ ██╔══██╗╚██╗ ██╔╝██╔══██╗██╔══██╗██╔════╝ ██╔════╝ 
██║   ██║██║   ██║███████║██║      ██████╔╝ ╚████╔╝ ██████╔╝███████║███████╗ ███████╗ 
██║   ██║██║   ██║██╔══██║██║      ██╔══██╗  ╚██╔╝  ██╔═══╝ ██╔══██║╚════██║ ╚════██║ 
╚██████╔╝╚██████╔╝██║  ██║╚██████╗ ██████╔╝   ██║   ██║     ██║  ██║███████║ ███████║ 
 ╚═════╝  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═════╝    ╚═╝   ╚═╝     ╚═╝  ╚═╝╚══════╝ ╚══════╝ 
`

// ============================================================================
//  SHARED ENGINE  —  types, CLI, export (txt/md/json/csv/sarif), grading,
//  HOW TO USE renderer, interactive red/black TUI, and domain utilities.
//  This block is identical across every OWL Batch-3 tool; each tool supplies
//  its own deep domain engine (catalogs, parsers, generators, scoring) that
//  plugs into the hooks declared at the bottom of this file.
// ============================================================================

// Finding is a single analysis result with MITRE ATT&CK mapping and a score.
type Finding struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Category    string   `json:"category"`
	Detail      string   `json:"detail"`
	Evidence    string   `json:"evidence"`
	Remediation string   `json:"remediation"`
	Mitre       []string `json:"mitre"`
	Score       int      `json:"score"`
	Ref         string   `json:"ref,omitempty"`
}

// Section is a titled block of lines used by HOW TO USE and catalog views.
type Section struct {
	Title string
	Lines []string
}

// MenuItem is one interactive action in the TUI.
type MenuItem struct {
	Label  string
	Action func()
}

// AnalysisResult is the full output of a domain analysis or demo run.
type AnalysisResult struct {
	Target   string            `json:"target"`
	Tool     string            `json:"tool"`
	When     string            `json:"when"`
	Findings []Finding         `json:"findings"`
	Stats    map[string]string `json:"stats"`
	Grade    string            `json:"grade"`
	Notes    []string          `json:"notes,omitempty"`
}

// ---------------------------------------------------------------------------
//  Severity model
// ---------------------------------------------------------------------------
