package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aryakoste/depdoctor/core"
	"github.com/aryakoste/depdoctor/ecosystems/gomod"
	"github.com/aryakoste/depdoctor/ecosystems/maven"
	"github.com/aryakoste/depdoctor/ecosystems/node"
	"github.com/aryakoste/depdoctor/ecosystems/python"
	"github.com/aryakoste/depdoctor/explain"
	"github.com/aryakoste/depdoctor/osv"
	"github.com/aryakoste/depdoctor/report"
)

func main() {
	var (
		doFix     = flag.Bool("fix", false, "apply low/moderate-risk fixes")
		dryRun    = flag.Bool("dry-run", false, "with --fix, show what would change without writing")
		doExplain = flag.Bool("explain", false, "add AI plain-english explanations (needs ANTHROPIC_API_KEY)")
		asJSON    = flag.Bool("json", false, "emit JSON instead of text")
		only      = flag.String("only", "", "restrict to a single ecosystem: npm, go, Maven, PyPI")
	)
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: depdoctor [flags] <project-path>")
		fmt.Fprintln(os.Stderr, "Supports: npm, Go modules, Maven, Python")
		flag.PrintDefaults()
	}
	flag.Parse()

	root := "."
	if flag.NArg() >= 1 {
		root = flag.Arg(0)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		die("resolve path: %v", err)
	}
	if _, err := os.Stat(absRoot); err != nil {
		die("path not found: %s", absRoot)
	}

	plugins := []core.Plugin{node.New(), gomod.New(), maven.New(), python.New()}
	if *only != "" {
		filtered := plugins[:0]
		for _, p := range plugins {
			if string(p.Name()) == *only {
				filtered = append(filtered, p)
			}
		}
		plugins = filtered
		if len(plugins) == 0 {
			die("unknown ecosystem %q (valid: npm, go, Maven, PyPI)", *only)
		}
	}

	orch := &core.ScanOrchestrator{
		Plugins:  plugins,
		OSVQuery: osv.Query,
		Logger: func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "warn: "+format+"\n", args...)
		},
	}

	vulns, ecos, err := orch.Run(absRoot)
	if err != nil {
		die("scan: %v", err)
	}
	if len(ecos) == 0 {
		die("no supported manifest found in %s (looked for package.json, go.mod, pom.xml, requirements.txt, pyproject.toml)", absRoot)
	}

	bundle := report.Bundle{
		Ecosystems: ecos,
		Vulns:      vulns,
		Plans:      orch.PlanAll(absRoot, vulns),
	}

	if *doExplain {
		ex := explain.New()
		if !ex.Enabled() {
			fmt.Fprintln(os.Stderr, "warning: --explain set but ANTHROPIC_API_KEY is empty; skipping")
		} else {
			bundle.Explanations = map[string]string{}
			for _, v := range vulns {
				text, err := ex.Explain(v)
				if err != nil {
					fmt.Fprintf(os.Stderr, "explain %s: %v\n", v.Package, err)
					continue
				}
				bundle.Explanations[v.ID] = text
			}
		}
	}

	if *doFix {
		for _, plan := range bundle.Plans {
			bundle.ApplyResults = append(bundle.ApplyResults, orch.ApplyPlan(absRoot, plan, *dryRun))
		}
	}

	if *asJSON {
		if err := report.WriteJSON(os.Stdout, bundle); err != nil {
			die("write json: %v", err)
		}
	} else {
		report.WriteText(os.Stdout, bundle)
	}

	if len(bundle.Vulns) > 0 && !*doFix {
		os.Exit(1)
	}
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "depdoctor: "+format+"\n", args...)
	os.Exit(2)
}
