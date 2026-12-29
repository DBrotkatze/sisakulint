package ir

import (
	"path"
	"slices"
	"strings"

	"github.com/gh-intel/sisakulint/actions/agent"
	"github.com/gh-intel/sisakulint/actions/analysis"
	"github.com/gh-intel/sisakulint/actions/facts"
	"github.com/gh-intel/sisakulint/actions/prcode"
	"github.com/gh-intel/sisakulint/actions/shell"
	"github.com/gh-intel/sisakulint/actions/taint"
	"github.com/gh-intel/sisakulint/actions/workflow"
)

// sinklessJobs are, by their IDs, the jobs of the workflow in which the
// linter sees no way for an attacker's code to run, and leaves nothing it
// cannot read that could be one. It is made for jobs that an attacker's
// event runs, and errs to the other side: a job is not one of them when
//
//   - it calls a reusable workflow, or its steps are not read;
//   - a step is an action of the repository (./), an image, an action of
//     another owner than GitHub that is not pinned to a commit SHA, or an AI
//     agent;
//   - a step restores a cache, takes an artifact or a pull request's code, or
//     checks out by a ref or a repository with a ${{ }};
//   - a script is not one of bash or sh, or a command of it brings or may
//     run what an attacker writes (sinklessCommand);
//   - a value that an attacker controls, or that the linter cannot tell, is
//     in a script by ${{ }}, in a word that a command may read as code or as
//     an option that runs a program, in a variable that a script runs, in a
//     file command, or in an input of an action;
//   - a step writes text that is not all in the script to a file, and a
//     step, the same or another in any order, runs a program that may read
//     the file as code (writesFile, onlyReads): bash x.sh, make.
//
// The code of an action pinned to a commit SHA is not read, a composite
// action's with --online included, so that the answer is one of the file
// alone: what such an action does with the event is the finding of the rule
// that reads it.
func (x *IR) sinklessJobs() map[string]bool {
	w := x.workflow
	if w == nil || x.origin != nil {
		return nil // the events of a remote called workflow are its caller's
	}
	bad := map[string]bool{}
	mark := func(j *workflow.Job) {
		if j != nil {
			bad[j.ID.AsString()] = true
		}
	}
	out := map[string]bool{}
	for _, je := range w.Jobs.Value.Entries {
		if je.Value.Status != workflow.Present {
			continue
		}
		j := je.Value.Value
		id := j.ID.AsString()
		out[id] = true
		if j.Uses.Status != workflow.Absent || j.Steps.Status != workflow.Present {
			mark(&j)
			continue
		}
		writes, runs := false, false
		for i := range j.Steps.Value.Items {
			w, r := x.stepFiles(&j.Steps.Value.Items[i])
			writes, runs = writes || w, runs || r
			if t := &j.Steps.Value.Items[i]; !x.sinklessStep(t) || t.Run.Status == workflow.Present && !x.sinklessRun(&j, t) {
				mark(&j)
				break
			}
		}
		if writes && runs {
			mark(&j)
		}
	}
	x.allSinks()
	for _, s := range x.analysis.Sinks {
		if undecided(s.Refs) || slices.ContainsFunc(s.Arguments, func(a taint.CommandArgument) bool { return !x.dataArgument(s, a) }) || len(s.VariableCodes)+len(s.EnvironmentFileWrites)+len(s.InconclusiveWrites)+len(s.LogWrites) > 0 || s.CallsNotRead.OK {
			mark(s.Job)
		}
	}
	for _, v := range taint.StepValues(x.callersOf(), x.name, w, nil, func(s workflow.Step) []taint.Pick {
		if s.Uses.Status != workflow.Present || s.With.Status != workflow.Present {
			return nil
		}
		var out []taint.Pick
		for _, e := range s.With.Value.Entries {
			if e.Value.Status == workflow.Present {
				out = append(out, taint.Pick{Value: e.Value.Value})
			}
		}
		return out
	}) {
		if undecided(v.Refs) {
			mark(v.Job)
		}
	}
	for _, s := range prcode.AnalyzeRunCheckouts(x.callersOf(), x.name, w, x.scripts) {
		mark(s.Job)
	}
	for _, s := range prcode.AnalyzeDownloadsIn(x.callersOf(), x.name, w, nil, x.scripts) {
		mark(s.Job)
	}
	for id := range bad {
		delete(out, id)
	}
	return out
}

// undecided is whether an attacker controls one of refs, or may.
func undecided(refs []taint.ExprRef) bool {
	for _, r := range refs {
		if r.Verdict != analysis.NotControlled {
			return true
		}
	}
	return false
}

// startsCode is whether the JavaScript of a github-script step may start a
// program, or run a string as code: the script gets the event as
// context.payload with no ${{ }}. The linter does not parse JavaScript, so
// each text that such a call holds counts, in a comment too.
func startsCode(js string) bool {
	return slices.ContainsFunc([]string{"exec", "spawn", "fork(", "eval", "Function(", "runIn"}, func(s string) bool { return strings.Contains(js, s) })
}

// scriptWrites are what the JavaScript of a github-script step holds when
// it writes a file, or a variable or the PATH of the steps after it.
var scriptWrites = []string{"writeFile", "appendFile", "createWriteStream", "writeSync", "copyFile", "rename", "Bun.write", "writev", "cp(", "mv(", "downloadTool", "exportVariable", "addPath", "GITHUB_ENV", "GITHUB_PATH"}

// stepFiles are whether the step s may write a file whose text is not all
// in the workflow, and whether it may run a file as code. A run of another
// shell than bash or sh is not a sinklessRun, whatever this gives.
func (x *IR) stepFiles(s *workflow.Step) (writes, runs bool) {
	if s.Uses.Status == workflow.Present && s.With.Status == workflow.Present {
		if u := s.Uses.Value; !strings.EqualFold(u.Owner.Text, "actions") || !strings.EqualFold(u.Repo.Text, "github-script") {
			return false, false
		}
		for _, e := range s.With.Value.Entries {
			if strings.EqualFold(e.Key.AsString(), "script") && e.Value.Status == workflow.Present {
				js := e.Value.Value.Text()
				has := func(t string) bool { return strings.Contains(js, t) }
				writes = writes || slices.ContainsFunc(scriptWrites, has)
				runs = runs || has("require(") || has("import(") // a module of the workspace
			}
		}
		return writes, runs
	}
	if s.Run.Status != workflow.Present {
		return false, false
	}
	masked := taint.Masked(s.Run.Value)
	shell.Walk(masked, taint.ReadScript(x.scripts, s.Run.Value).Script.List, shell.Enclosing{}, shell.Visitor{Command: func(c shell.Command, _ shell.Enclosing) bool {
		switch c := c.(type) {
		case *shell.Simple:
			words := shell.WordsOf(masked, c)
			writes = writes || writesFile(words) || !printsLiteral(words) && slices.ContainsFunc(c.Redirects, func(r shell.Redirect) bool { return toFile(masked, r) })
			runs = runs || !onlyReads(words)
		case *shell.Compound:
			writes = writes || slices.ContainsFunc(c.Redirects, func(r shell.Redirect) bool { return toFile(masked, r) })
		}
		return true
	}})
	return writes, runs
}

// toFile is whether r writes a file that a program may run: not /dev/null,
// the summary of the step, or its outputs, which are references of their
// own where a later step reads them.
func toFile(script string, r shell.Redirect) bool {
	switch r.Op {
	case shell.RedirOut, shell.RedirAppend, shell.RedirClobber, shell.RedirReadWrite, shell.RedirAll, shell.RedirAppendAll:
	case shell.RedirDupOut:
		t, ok := shell.Literal(script, r.Target)
		return !ok || strings.Trim(t, "0123456789-") != "" // >&2 is a descriptor, >&file a file
	default:
		return false
	}
	if t, ok := shell.Literal(script, r.Target); ok {
		return !slices.Contains([]string{"/dev/null", "/dev/stdout", "/dev/stderr"}, t)
	}
	if p := r.Target.Parts; len(p) == 1 && p[0].Kind == shell.PartParam {
		n := p[0].Name.String()
		return n != "GITHUB_STEP_SUMMARY" && n != "GITHUB_OUTPUT"
	}
	return true
}

// printsLiteral is whether the command of words prints only text that is in
// the script.
func printsLiteral(words []shell.CommandWord) bool {
	return len(words) > 0 && words[0].Known && (words[0].Text == "echo" || words[0].Text == "printf") &&
		!slices.ContainsFunc(words, func(w shell.CommandWord) bool { return !w.Known })
}

// fileWriters are the commands that write a file their words name.
var fileWriters = []string{"tee", "dd", "sponge", "patch", "ed", "ex", "split", "csplit", "tar", "bsdtar", "cpio", "unzip", "7z"}

// writesFile is whether the command of words writes a file by a word of
// its own (tee x), or by an option (sort -o x, sed -i).
func writesFile(words []shell.CommandWord) bool {
	for i, w := range words {
		if !w.Known {
			continue
		}
		name, rest := path.Base(w.Text), words[i+1:]
		option := func(ps ...string) bool {
			return slices.ContainsFunc(rest, func(w shell.CommandWord) bool {
				return slices.ContainsFunc(ps, func(p string) bool { return strings.HasPrefix(w.Text+w.Prefix, p) })
			})
		}
		switch {
		case slices.Contains(fileWriters, name):
			return true
		case name == "sed" && (option("-i", "--in-place") || slices.ContainsFunc(rest, func(w shell.CommandWord) bool { return !w.Known })):
			return true // the command w of a script writes a file too
		case name == "sort" && option("-o", "--output"), name == "awk" || name == "gawk" || name == "mawk":
			return true
		}
	}
	return false
}

// readers are the commands that run no file of the workspace as code, so
// that a file a step wrote is data to them.
var readers = []string{
	":", "[", "[[", "awk", "basename", "break", "cat", "cd", "chmod", "column", "comm", "continue", "cp", "curl", "cut", "date", "declare", "diff", "dirname",
	"echo", "exit", "export", "expr", "false", "fold", "gawk", "gh", "git", "grep", "egrep", "fgrep", "head", "jq", "local", "ls", "mapfile", "mawk", "md5sum", "mkdir",
	"mktemp", "mv", "nl", "paste", "printenv", "printf", "pwd", "read", "readarray", "readonly", "realpath", "return", "rev", "rm", "sed", "seq", "set", "sha256sum",
	"shift", "shopt", "sleep", "sort", "stat", "tac", "tail", "tee", "test", "touch", "tr", "true", "truncate", "tsort", "umask", "uname", "uniq", "unset", "wait",
	"wc", "wget", "yq",
}

// onlyReads is whether the command of words is one of readers, alone: a
// wrapper (sudo, env, timeout) runs what comes after it.
func onlyReads(words []shell.CommandWord) bool {
	return len(words) == 0 || words[0].Known && slices.Contains(readers, words[0].Text)
}

// printers are the readers that the table of commands may not have and that
// only print or compare the words they get.
var printers = []string{"echo", "printf", "test", "["}

// dataArgument is whether the command of a, a word of the run s with a value
// an attacker may control in it, is known to read the word as data.
func (x *IR) dataArgument(s taint.Sink, a taint.CommandArgument) bool {
	name, _, _ := strings.Cut(a.Command, " ")
	if !a.Quoted || !slices.Contains(readers, name) {
		return false // npm install "$X" installs what the value names
	}
	if a.Entry == nil {
		return slices.Contains(printers, name)
	}
	o := x.commandArgumentOf(s, a, s.Value.Text())
	return !(o.Runs && o.OptionPlace)
}

// sinklessRun is whether the run of the step s of j is one of bash or sh
// each of whose commands is a sinklessCommand.
func (x *IR) sinklessRun(j *workflow.Job, s *workflow.Step) bool {
	switch taint.ShellOf(x.workflow, j, *s) {
	case taint.ShellBash, taint.ShellSh:
	default:
		return false
	}
	masked, ok := taint.Masked(s.Run.Value), true
	shell.Walk(masked, taint.ReadScript(x.scripts, s.Run.Value).Script.List, shell.Enclosing{}, shell.Visitor{Command: func(c shell.Command, at shell.Enclosing) bool {
		c1, simple := c.(*shell.Simple)
		if !simple {
			return true
		}
		words := shell.WordsOf(masked, c1)
		ok = ok && sinklessCommand(words) && (at.Pipeline == nil || onlyReads(words) || literalInput(masked, at.Pipeline.Commands[:at.Element]))
		return true
	}})
	return ok
}

// literalInput is whether the commands before write to a pipe only what the
// script gives in full: commands of literals alone, and none of gh, which
// reads what others write on GitHub. A program that is not one of readers
// may run what it reads (bash -s, npm install of a list).
func literalInput(script string, before []shell.Command) bool {
	ok := true
	shell.WalkSimple(before, func(c *shell.Simple) {
		for _, w := range shell.WordsOf(script, c) {
			ok = ok && w.Known && path.Base(w.Text) != "gh"
		}
	})
	return ok
}

// sinklessCommand is whether the command of words is seen neither to bring a
// file that an attacker may have written (fetches) nor to run code the
// linter does not read: a command named by a variable, code in an argument
// (bash -c, eval) and a shell or an interpreter with no file, which reads
// its standard input.
func sinklessCommand(words []shell.CommandWord) bool {
	if len(words) == 0 {
		return true // only assignments and redirects
	}
	if words[0].Known && words[0].Text == "[[" {
		// it reads a word as code only as arithmetic, or as the name of a variable
		return !slices.ContainsFunc(words, func(w shell.CommandWord) bool { return w.Known && slices.Contains(arithmeticTests, w.Text) })
	}
	if len(words) > 1 && words[0].Known && (words[0].Text == "source" || words[0].Text == ".") {
		return words[1].Known && !strings.HasPrefix(words[1].Text, "/dev/") // else a file of the repository or of the runner
	}
	m := shell.LookupCommand(words)
	if m.Command >= 0 && !words[m.Command].Known || slices.Contains(m.Readings, shell.ArgumentReadingCode) || slices.Contains(m.Readings, shell.ArgumentReadingProgram) {
		return false
	}
	for i, w := range words {
		if w.Known && fetches(path.Base(w.Text), words[i+1:]) {
			return false // after a wrapper too, one that the table does not have included
		}
	}
	if m.Entry == nil {
		return true
	}
	unknown := func(w shell.CommandWord) bool { return !w.Known }
	args := words[m.Command+1:]
	if m.Entry.Has(shell.CommandTraitCodeArguments) && slices.ContainsFunc(args, unknown) {
		return false
	}
	if m.Entry.Has(shell.CommandTraitCodeStdin) {
		return !slices.ContainsFunc(args, unknown) && runsNamedFile(args)
	}
	return true
}

// runsNamedFile is whether the words args of a shell or an interpreter name
// first, by a literal, the file it runs, which is then the one of the
// repository. Only the options of set that take no value may come before the
// file: another option may take the next word as its value (bash -o
// pipefail) or read the code from the standard input (bash -s).
func runsNamedFile(args []shell.CommandWord) bool {
	for _, w := range args {
		if o, ok := strings.CutPrefix(w.Text, "-"); ok {
			if o == "" || strings.Trim(o, "eux") != "" {
				return false
			}
			continue
		}
		return !strings.HasPrefix(w.Text, "/dev/") && !strings.HasPrefix(w.Text, "/proc/")
	}
	return false
}

// installers are the commands that fetch, build or run what their words
// name: a word that the script does not give may name the attacker's.
var installers = []string{
	"apk", "apt", "apt-get", "brew", "bun", "bunx", "bundle", "cargo", "choco", "composer", "conda", "corepack", "deno", "dnf", "docker", "dotnet", "gem", "go",
	"helm", "just", "kubectl", "make", "mamba", "mvn", "gradle", "nix", "nix-env", "nix-shell", "npm", "npx", "nuget", "pip", "pip3", "pipx", "pnpm", "pnpx", "podman",
	"poetry", "rake", "rustup", "snap", "ssh", "task", "terraform", "uv", "uvx", "yarn", "yum",
}

// arithmeticTests are the operators of [[ ]] whose operands bash reads as
// arithmetic, or as the name of a variable, whose subscript is.
var arithmeticTests = []string{"-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-v", "-R"}

// gitFetches are the subcommands of git that change the files of the
// workspace, or bring commits to change them by.
var gitFetches = []string{"am", "apply", "checkout", "cherry-pick", "clone", "fetch", "merge", "pull", "read-tree", "rebase", "reset", "restore", "submodule", "switch", "worktree"}

// fetches is whether the command name with the words args may bring a file
// that the attacker chooses: a download, an artifact, a diff or a commit
// that is not named by literals alone.
func fetches(name string, args []shell.CommandWord) bool {
	has := func(s ...string) bool {
		return slices.ContainsFunc(args, func(w shell.CommandWord) bool { return w.Known && slices.Contains(s, w.Text) })
	}
	literal := !slices.ContainsFunc(args, func(w shell.CommandWord) bool { return !w.Known })
	if slices.Contains(installers, name) {
		return !literal
	}
	switch name {
	case "gh":
		switch {
		case has("extension", "ext", "alias"):
			return !literal
		case has("checkout", "co", "diff", "download", "clone"):
			return true
		case has("api"):
			return slices.ContainsFunc(args, func(w shell.CommandWord) bool {
				t := w.Text + w.Prefix
				return slices.ContainsFunc([]string{"artifacts", "zipball", "tarball", "contents", "git/blobs"}, func(p string) bool { return strings.Contains(t, p) })
			}) || slices.ContainsFunc(args, func(w shell.CommandWord) bool { return !w.Known && w.Prefix == "" })
		}
	case "git":
		return !literal && (has(gitFetches...) || has("config", "-c")) || has("FETCH_HEAD", "apply", "am") // apply and am read a patch from the standard input
	case "curl", "wget":
		return !literal
	case "xargs", "parallel":
		return true // it makes the words of a command of its input
	}
	return false
}

// githubOwners are the owners of the actions that GitHub writes.
var githubOwners = []string{"actions", "github"}

// sinklessStep is whether the step s, apart from the values in it
// (sinklessJobs), brings nothing that an attacker may have written.
func (x *IR) sinklessStep(s *workflow.Step) bool {
	switch s.Uses.Status {
	case workflow.Absent:
		return s.Run.Status == workflow.Absent || s.Run.Status == workflow.Present
	case workflow.Present:
	default:
		return false
	}
	u := s.Uses.Value
	if u.Kind != workflow.UsesRemote || s.With.Status == workflow.Dynamic {
		return false
	}
	if _, ok := agent.Of(*s); ok {
		return false
	}
	owner, repo := strings.ToLower(u.Owner.Text), strings.ToLower(u.Repo.Text)
	if _, err := facts.ParseSHA(u.Ref.Text); err != nil && owner != githubOwners[0] && owner != githubOwners[1] {
		return false
	}
	switch repo {
	case "cache", "download-artifact", "action-download-artifact":
		return false
	case "setup-go", "setup-node":
		return false // they restore a cache with no input that asks for one (setup-go from v4, setup-node from v5)
	}
	if s.With.Status != workflow.Present {
		return true
	}
	checkout := owner == "actions" && repo == "checkout"
	script := owner == "actions" && repo == "github-script"
	for _, e := range s.With.Value.Entries {
		key := strings.ToLower(e.Key.AsString())
		if strings.Contains(key, "cache") {
			return false // such as cache: npm of actions/setup-node
		}
		if script && key == "script" && (e.Value.Status != workflow.Present || startsCode(e.Value.Value.Text())) {
			return false
		}
		if checkout && (key == "ref" || key == "repository") && (e.Value.Status != workflow.Present || e.Value.Value.HasExpr()) {
			return false
		}
	}
	return true
}
