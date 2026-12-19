// Command vciy evaluates lockfiles and VEX documents against VCIY held version
// ranges and CISA KEV obligations.
//
// Reference hubs: https://vciy.com/verify, https://vciy.com/leaderboard,
// https://vciy.com/vex, and https://vciy.com/trust.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	vciycli "github.com/VoxellInc/vciy-cli"
)

func main() {
	lockfile := flag.String("lockfile", "go.mod", "lockfile path to evaluate")
	vexPath := flag.String("vex", "", "optional CycloneDX, OpenVEX, or CSAF file")
	repo := flag.String("repo", "", "repository name (defaults to working directory basename)")
	endpoint := flag.String("endpoint", os.Getenv("VCIY_API_URL"), "VCIY endpoint URL")
	token := flag.String("token", os.Getenv("VCIY_TOKEN"), "optional VCIY CI token")
	failOnKEV := flag.Bool("fail-on-kev", false, "exit 1 when findings or VEX claims conflict with CISA KEV")
	asJSON := flag.Bool("json", false, "print JSON response")
	flag.Parse()

	cwd, _ := os.Getwd()
	repoName := *repo
	if repoName == "" {
		repoName = filepath.Base(cwd)
	}

	lf, err := vciycli.LoadSanitizedFile(cwd, *lockfile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vciy: %v\n", err)
		os.Exit(2)
	}
	req := vciycli.EvaluateRequest{
		Repo:  repoName,
		Files: []vciycli.FileInput{lf},
	}
	if *vexPath != "" {
		vf, err := vciycli.LoadSanitizedFile(cwd, *vexPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "vciy: %v\n", err)
			os.Exit(2)
		}
		req.VEX = []vciycli.FileInput{vf}
	}

	cli := vciycli.NewClient(*endpoint, *token)
	resp, err := cli.Evaluate(context.Background(), req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vciy: %v\n", err)
		os.Exit(3)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(resp)
	} else {
		fmt.Print(vciycli.FormatReport(*resp, *failOnKEV))
	}
	if *failOnKEV && len(vciycli.KEVGateFailures(*resp)) > 0 {
		os.Exit(1)
	}
}
