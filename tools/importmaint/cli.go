package importmaint

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

type acceptanceFlags []string

func (a *acceptanceFlags) String() string     { return strings.Join(*a, ",") }
func (a *acceptanceFlags) Set(s string) error { *a = append(*a, s); return nil }

type Report struct {
	Status     string  `json:"status"`
	Plan       *Plan   `json:"plan,omitempty"`
	Result     *Result `json:"result,omitempty"`
	Diagnostic any     `json:"diagnostic,omitempty"`
}

func SavePlan(path string, p Plan) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	fd, name, err := parent(path)
	if err != nil {
		return err
	}
	defer closeFD(fd)
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err = writeAt(fd, name, append(raw, '\n'), 0600); err != nil {
		return err
	}
	return syncFD(fd)
}
func Run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 1 && args[0] == "--version" {
		fmt.Fprintf(out, "wbl-imports %s\nWaferbyte Language 1.2\nTooling API 1\n", Version)
		return 0
	}
	if len(args) == 0 {
		fmt.Fprintln(errOut, "usage: wbl-imports check|plan|apply|recover --project wbl.json [--json]; plan --out FILE; apply --plan FILE --expect-plan SHA256; repeated --accept-external PATH=SHA256")
		return 2
	}
	command := args[0]
	fs := flag.NewFlagSet("wbl-imports "+command, flag.ContinueOnError)
	fs.SetOutput(errOut)
	manifest := fs.String("project", "wbl.json", "existing WBL project manifest")
	machine := fs.Bool("json", false, "machine-readable report")
	output := fs.String("out", "", "create-only plan file (plan only)")
	input := fs.String("plan", "", "reviewed plan file (apply only)")
	expected := fs.String("expect-plan", "", "reviewed plan ID (required for apply)")
	var accepted acceptanceFlags
	fs.Var(&accepted, "accept-external", "reviewed logical target=exact SHA-256; repeat as needed")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	report := Report{}
	var failure error
	exit := 0
	emit := func() int {
		if failure != nil {
			report.Diagnostic = Diagnostic(failure)
			if exit == 0 {
				exit = 2
			}
			if e, ok := failure.(*Error); ok && (e.Code == "E-IMPORT-RECOVERY" || e.Code == "E-IMPORT-BUSY") {
				exit = 4
			}
		}
		if *machine {
			encoder := json.NewEncoder(out)
			encoder.SetIndent("", "  ")
			_ = encoder.Encode(report)
		} else {
			if report.Plan != nil {
				preview(out, *report.Plan)
			}
			if report.Result != nil {
				fmt.Fprintf(out, "%s: %d changed files\n", report.Result.Status, report.Result.ChangedFiles)
			}
			if failure != nil {
				fmt.Fprintln(errOut, failure)
			} else if report.Plan == nil && report.Result == nil {
				fmt.Fprintln(out, report.Status)
			}
		}
		return exit
	}
	if fs.NArg() != 0 {
		failure = fmt.Errorf("unexpected positional arguments")
		return emit()
	}
	if command != "check" && command != "plan" && command != "apply" && command != "recover" {
		failure = fmt.Errorf("unknown import-maintenance command %q", command)
		return emit()
	}
	if command != "plan" && *output != "" || command != "apply" && (*input != "" || *expected != "") || command == "recover" && len(accepted) > 0 || command == "check" && len(accepted) > 0 {
		failure = fmt.Errorf("option is not valid for this command")
		return emit()
	}
	accepts := map[string]string{}
	for _, entry := range accepted {
		i := strings.LastIndex(entry, "=")
		if i <= 0 {
			failure = fmt.Errorf("external acceptance requires PATH=SHA256")
			return emit()
		}
		k, v := entry[:i], entry[i+1:]
		if _, ok := accepts[k]; ok {
			failure = fmt.Errorf("duplicate external acceptance for %q", k)
			return emit()
		}
		accepts[k] = v
	}
	engine := Engine{}
	switch command {
	case "check":
		failure = engine.Check(ctx, *manifest)
		if failure != nil {
			report.Status = "STALE_OR_INVALID"
			exit = 1
		} else {
			report.Status = "SYNCHRONIZED"
		}
	case "plan":
		var p Plan
		p, failure = engine.Plan(ctx, *manifest, accepts)
		if failure != nil {
			return emit()
		}
		report.Plan = &p
		if *output != "" {
			if failure = SavePlan(*output, p); failure != nil {
				return emit()
			}
		}
		report.Status = "PLAN_READY"
		if p.Blocked {
			report.Status = "EXTERNAL_REVIEW_REQUIRED"
			if failure == nil {
				failure = problem("E-IMPORT-EXTERNAL", p.Project, "review each changed external target and explicitly accept its exact current SHA-256 before applying")
			}
			exit = 2
		}
	case "apply":
		if *input == "" || *expected == "" {
			failure = fmt.Errorf("apply requires --plan FILE and --expect-plan ID")
			return emit()
		}
		path, er := filepath.Abs(*input)
		if er != nil {
			failure = er
			return emit()
		}
		raw, _, er := safeRead(path)
		if er != nil {
			failure = er
			return emit()
		}
		p, er := ReadPlan(raw)
		if er != nil {
			failure = er
			return emit()
		}
		if p.ID != *expected {
			failure = problem("E-IMPORT-STALE-PLAN", path, "plan ID differs from the explicitly reviewed ID")
			return emit()
		}
		r, er := engine.Apply(ctx, *manifest, p, accepts)
		failure = er
		if er == nil {
			report.Result = &r
			report.Status = r.Status
		}
	case "recover":
		r, er := engine.Recover(*manifest)
		failure = er
		if er == nil {
			report.Result = &r
			report.Status = r.Status
		}
	}
	return emit()
}
func preview(w io.Writer, p Plan) {
	fmt.Fprintf(w, "Plan %s\nProject: %s\n%d selected sources; %d files to update; proposed imports verified=%v\n", p.ID, p.Project, len(p.Sources), len(p.Changes), p.ProposedImportsVerified)
	for _, c := range p.Changes {
		fmt.Fprintf(w, "%s\n  file SHA-256 %s -> %s\n", c.Path, c.BeforeSHA256, c.AfterSHA256)
		for _, r := range c.Replacements {
			fmt.Fprintf(w, "  line %d -> %s\n    - %s\n    + %s\n", r.Line, r.Target, r.Before, r.After)
		}
	}
	for _, source := range p.Sources {
		if !source.Owned {
			fmt.Fprintf(w, "READ-ONLY dependency: %s SHA-256 %s\n", source.Path, source.SHA256)
		}
	}
	for _, r := range p.Reviews {
		fmt.Fprintf(w, "EXTERNAL REVIEW accepted=%v\n  target: %s\n  current SHA-256: %s\n", r.Accepted, r.Target, r.Actual)
	}
}
