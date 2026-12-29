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
//     file command, or in an input of an action.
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
		for i := range j.Steps.Value.Items {
			if t := &j.Steps.Value.Items[i]; !x.sinklessStep(t) || t.Run.Status == workflow.Present && !x.sinklessRun(&j, t) {
				mark(&j)
				break
			}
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

// printers are the commands that the table of commands does not have and
// that only print or compare the words they get.
var printers = []string{"echo", "printf", "test", "["}

// dataArgument is whether the command of a, a word of the run s with a value
// an attacker may control in it, is known to read the word as data.
func (x *IR) dataArgument(s taint.Sink, a taint.CommandArgument) bool {
	if a.Entry == nil {
		return a.Quoted && slices.Contains(printers, a.Command)
	}
	o := x.commandArgumentOf(s, a, s.Value.Text())
	return a.Quoted && !(o.Runs && o.OptionPlace)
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
	shell.WalkSimple(taint.ReadScript(x.scripts, s.Run.Value).Script.List, func(c *shell.Simple) {
		ok = ok && sinklessCommand(shell.WordsOf(masked, c))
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
		// a file named by a literal is the one of the repository
		return slices.ContainsFunc(args, func(w shell.CommandWord) bool { return w.Known && !strings.HasPrefix(w.Text, "-") }) && !slices.ContainsFunc(args, unknown)
	}
	return true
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
	switch name {
	case "gh":
		switch {
		case has("checkout", "co", "diff", "download", "clone"):
			return true
		case has("api"):
			return slices.ContainsFunc(args, func(w shell.CommandWord) bool {
				t := w.Text + w.Prefix
				return slices.ContainsFunc([]string{"artifacts", "zipball", "tarball", "contents", "git/blobs"}, func(p string) bool { return strings.Contains(t, p) })
			}) || slices.ContainsFunc(args, func(w shell.CommandWord) bool { return !w.Known && w.Prefix == "" })
		}
	case "git":
		return !literal && has(gitFetches...) || has("FETCH_HEAD")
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
