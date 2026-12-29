package rules

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gh-intel/sisakulint/actions/facts"
	"github.com/gh-intel/sisakulint/actions/lint"
)

// exposureFacts answers the facts of the rules of jobs: whether the default
// token writes, whether an environment approves, whether the repository is
// public.
type exposureFacts struct{ writes, protected, public *bool }

func (e exposureFacts) Resolve(_ context.Context, q facts.Query) facts.RawAnswer {
	var v *bool
	switch q.(type) {
	case facts.RepoDefaultTokenWrite:
		v = e.writes
	case facts.RepoEnvironmentProtected:
		v = e.protected
	case facts.RepoPublic:
		v = e.public
	}
	if v == nil {
		return facts.RawAnswer{State: facts.StateUnknown, Reason: "not in the table"}
	}
	b, _ := json.Marshal(*v)
	return facts.RawAnswer{State: facts.StateFound, Value: b}
}

const (
	writeCond = `{"query":{"kind":"repo.default-token-write"},"eq":true}`
	envCond   = `{"query":{"kind":"repo.environment-protected","environment":"production"},"eq":false}`
	readKey   = "      - run: ./deploy\n        env: {K: '${{ secrets.DEPLOY_KEY }}'}\n"
)

func exposedJob(on, perms, extra, steps string) string {
	return "on: " + on + "\n" + perms + "jobs:\n  a:\n    runs-on: ubuntu-latest\n" + extra + "    steps:\n" + steps
}

// TestDangerousTriggers: the kinds of dangerous-triggers by the event and
// the permissions.
func TestDangerousTriggers(t *testing.T) {
	type want struct{ kind, cond string }
	for _, c := range []struct {
		name, src string
		want      []want
	}{
		{"written write", exposedJob("issues", "permissions: {issues: write}\n", "", "      - run: echo\n"), []want{{"dangerous-triggers.limited-token-write", ""}}},
		{"limited scopes and reads", exposedJob("issues", "permissions: {contents: read, pull-requests: write, statuses: write, checks: write, discussions: write}\n", "", "      - run: echo\n"), []want{{"dangerous-triggers.limited-token-write", ""}}},
		{"a limited scope and contents", exposedJob("issues", "permissions: {issues: write, contents: write}\n", "", "      - run: echo\n"), []want{{"dangerous-triggers.token-write-no-sink", ""}}},
		{"actions", exposedJob("issues", "permissions: {issues: write, actions: write}\n", "", "      - run: echo\n"), []want{{"dangerous-triggers.token-write-no-sink", ""}}},
		{"the job's limited scope over the workflow's", exposedJob("issues", "permissions: write-all\n", "    permissions: {statuses: write}\n", "      - run: echo\n"), []want{{"dangerous-triggers.limited-token-write", ""}}},
		{"limited, environment", exposedJob("issues", "permissions: {issues: write}\n", "    environment: production\n", "      - run: echo\n"), []want{{"dangerous-triggers.limited-token-write", envCond}}},
		{"unwritten", exposedJob("issues", "", "", "      - run: echo\n"), []want{{"dangerous-triggers.token-write-no-sink", writeCond}}},
		{"read only", exposedJob("issues", "permissions: {contents: read}\n", "", "      - run: echo\n"), nil},
		{"secrets", exposedJob("issue_comment", "permissions: {}\n", "", readKey), []want{{"dangerous-triggers.secrets-no-sink", ""}}},
		{"both", exposedJob("pull_request_target", "permissions: write-all\n", "", readKey), []want{{"dangerous-triggers.token-write-no-sink", ""}, {"dangerous-triggers.secrets-no-sink", ""}}},
		{"environment", exposedJob("issues", "", "    environment: production\n", readKey),
			[]want{{"dangerous-triggers.token-write-no-sink", `{"all":[` + envCond + `,` + writeCond + `]}`}, {"dangerous-triggers.secrets-no-sink", envCond}}},
		{"label", exposedJob("{pull_request_target: {types: [labeled]}}", "permissions: write-all\n", "", readKey), nil},
		{"push", exposedJob("push", "permissions: write-all\n", "", readKey), nil},
		{"pull_request", exposedJob("pull_request", "permissions: write-all\n", "", readKey), nil},
		{"if push", exposedJob("[push, issues]", "permissions: write-all\n", "    if: github.event_name == 'push'\n", readKey), nil},
		{"called", exposedJob("workflow_call", "permissions: write-all\n", "", readKey), nil},
		{"workflow_run, pull_request of the repository", exposedJob("workflow_run", "permissions: {actions: write}\n", "    if: github.event.workflow_run.event == 'pull_request' && github.event.workflow_run.head_repository.full_name == github.repository\n", readKey), nil},
		{"workflow_run, the head repository alone", exposedJob("workflow_run", "permissions: {actions: write}\n", "    if: github.event.workflow_run.head_repository.full_name == github.repository\n", readKey), []want{{"dangerous-triggers.token-write-no-sink", ""}, {"dangerous-triggers.secrets-no-sink", ""}}},
		{"workflow_run, pull_request alone", exposedJob("workflow_run", "permissions: {actions: write}\n", "    if: github.event.workflow_run.event == 'pull_request'\n", readKey), []want{{"dangerous-triggers.token-write-no-sink", ""}, {"dangerous-triggers.secrets-no-sink", ""}}},
		{"actor checked", exposedJob("{issue_comment: {types: [created]}}", "permissions: {contents: write}\n", "    if: contains(fromJson('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), github.event.comment.author_association)\n", readKey), nil},
		{"actor checked, issues too", exposedJob("[issue_comment, issues]", "permissions: {}\n", "    if: github.event_name == 'issues' || github.event.comment.author_association == 'OWNER'\n", readKey), []want{{"dangerous-triggers.secrets-no-sink", ""}}},
	} {
		rep, _, _ := checkRules(t, []lint.Rule{DangerousTriggers}, wfFile(c.src), exposureFacts{})
		if len(rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)) != len(c.want) {
			t.Errorf("%s: %d findings %+v", c.name, len(rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)), rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional))
			continue
		}
		got := map[string]string{}
		for _, f := range rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional) {
			got[f.Args.KindID().String()] = condJSON(t, f)
		}
		for _, w := range c.want {
			if cond, ok := got[w.kind]; !ok || cond != w.cond {
				t.Errorf("%s: %v; want %s %s", c.name, got, w.kind, w.cond)
			}
		}
	}
}

// TestDangerousTriggersNoSink: the jobs in which the linter sees no place
// for the attacker's code, and near them the jobs that keep the kinds
// token-write and secrets.
func TestDangerousTriggersNoSink(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	for _, c := range []struct {
		name, on, extra, steps string
		sinkless               bool
	}{
		{"a literal script of github-script", "issues", "", "      - uses: actions/github-script@v7\n        with: {script: 'core.info(context.payload.issue.title)'}\n", true},
		{"a value in github-script", "issues", "", "      - uses: actions/github-script@v7\n        with: {script: 'core.info(`${{ github.event.issue.title }}`)'}\n", false},
		{"a script of github-script that starts a program", "issues", "", "      - uses: actions/github-script@v7\n        with: {script: 'await exec.exec(context.payload.issue.title)'}\n", false},
		{"a value only in env, quoted", "issues", "", "      - run: printf '%s' \"$TITLE\"\n        env: {TITLE: '${{ github.event.issue.title }}'}\n", true},
		{"a value in the script", "issues", "", "      - run: echo '${{ github.event.issue.title }}'\n", false},
		{"a value by another spelling", "issues", "", "      - run: echo '${{ github['event'].issue['title'] }}'\n", false},
		{"a value in eval", "issues", "", "      - run: eval \"$TITLE\"\n        env: {TITLE: '${{ github.event.issue.title }}'}\n", false},
		{"a value in GITHUB_ENV", "issues", "", "      - run: echo \"T=$TITLE\" >> \"$GITHUB_ENV\"\n        env: {TITLE: '${{ github.event.issue.title }}'}\n", false},
		{"checkout with no ref", "pull_request_target", "", "      - uses: actions/checkout@v4\n      - run: ./deploy\n", true},
		{"checkout of a literal repository", "pull_request_target", "", "      - uses: actions/checkout@v4\n        with: {repository: o/other, path: x}\n", true},
		{"checkout of the head", "pull_request_target", "", "      - uses: actions/checkout@v4\n        with: {ref: '${{ github.event.pull_request.head.sha }}'}\n", false},
		{"checkout by an unread ref", "pull_request_target", "", "      - uses: actions/checkout@v4\n        with: {REF: '${{ vars.REF }}'}\n", false},
		{"checkout by gh", "pull_request_target", "", "      - run: gh pr checkout \"$N\" && make\n        env: {N: '${{ github.event.number }}'}\n", false},
		{"a pinned action", "issues", "", "      - uses: o/triage@" + sha + "\n        with: {label: bug}\n", true},
		{"a pinned action given a value", "issues", "", "      - uses: o/triage@" + sha + "\n        with: {title: '${{ github.event.issue.title }}'}\n", false},
		{"an action by a tag", "issues", "", "      - uses: o/triage@v1\n", false},
		{"an owner whose name starts as GitHub's", "issues", "", "      - uses: actions-x/labeler@v1\n", false},
		{"an action of the repository", "issues", "", "      - uses: ./.github/actions/x\n", false},
		{"an image", "issues", "", "      - uses: docker://alpine:3\n", false},
		{"a cache", "issues", "", "      - uses: actions/cache/restore@v4\n        with: {path: x, key: x}\n", false},
		{"a cache by an input", "issues", "", "      - uses: actions/setup-python@v5\n        with: {cache: pip}\n", false},
		{"a cache by default", "issues", "", "      - uses: actions/setup-go@v5\n", false},
		{"an artifact", "workflow_run", "", "      - uses: actions/download-artifact@v4\n        with: {run-id: '${{ github.event.workflow_run.id }}'}\n", false},
		{"an artifact by gh", "workflow_run", "", "      - run: gh run download \"$ID\"\n        env: {ID: '${{ github.event.workflow_run.id }}'}\n", false},
		{"a checkout by gh through sudo", "pull_request_target", "", "      - run: sudo gh pr checkout \"$N\"\n        env: {N: '${{ github.event.number }}'}\n", false},
		{"a fetch by git", "pull_request_target", "", "      - run: git fetch origin \"pull/$N/head\" && git checkout FETCH_HEAD\n        env: {N: '${{ github.event.number }}'}\n", false},
		{"a fetch of a literal branch", "pull_request_target", "", "      - run: git fetch origin main\n", true},
		{"an edit of the issue by gh", "issues", "", "      - run: gh issue edit \"$N\" --add-label triage\n        env: {N: '${{ github.event.issue.number }}'}\n", true},
		{"a pipe to a shell", "issues", "", "      - run: gh issue view 1 --json body | bash\n", false},
		{"a substitution in eval", "issues", "", "      - run: eval \"$(gh issue view 1 --json body)\"\n", false},
		{"code of -c", "issues", "", "      - run: bash -c \"$(gh issue view 1 --json body)\"\n", false},
		{"a command in a variable", "issues", "", "      - run: $CMD x\n", false},
		{"a script of the repository", "issues", "", "      - run: bash ./triage.sh\n", true},
		{"a value given to a program that is not read", "issues", "", "      - run: ./triage \"$TITLE\"\n        env: {TITLE: '${{ github.event.issue.title }}'}\n", false},
		{"a test of a variable", "issues", "", "      - run: |\n          if [[ \"$K\" != \"\" ]]; then make; fi\n", true},
		{"an arithmetic test of a variable", "issues", "", "      - run: |\n          if [[ \"$X\" -eq 1 ]]; then make; fi\n", false},
		{"a sourced file of the repository", "issues", "", "      - run: . ./env.sh\n", true},
		{"a sourced substitution", "issues", "", "      - run: source <(gh issue view 1)\n", false},
		{"a variable written to a file that runs", "issues", "", "      - run: |\n          printf '%s' \"$T\" > x.sh\n          bash x.sh\n        env: {T: '${{ github.event.issue.title }}'}\n", false},
		{"what gh reads written to a file that runs", "issues", "", "      - run: |\n          gh issue view 1 --json body -q .body > x.sh\n          bash x.sh\n", false},
		{"a file written in one step and sourced in another", "issues", "", "      - run: gh issue view 1 > x.sh\n      - run: source x.sh\n", false},
		{"a file written before make", "issues", "", "      - run: gh issue view 1 | tee Makefile\n      - run: make\n", false},
		{"a file written before python", "issues", "", "      - run: '{ gh issue view 1; } > x.py'\n      - run: python3 x.py\n", false},
		{"a file written under sudo tee", "issues", "", "      - run: gh issue view 1 | sudo tee x.sh\n      - run: ./x.sh\n", false},
		{"a file that github-script writes", "issues", "", "      - uses: actions/github-script@v7\n        with: {script: \"require('fs').writeFileSync('x.sh', context.payload.issue.title)\"}\n      - run: bash x.sh\n", false},
		{"a line of gh in GITHUB_ENV before a program", "issues", "", "      - run: echo \"B=$(gh issue view 1)\" >> \"$GITHUB_ENV\"\n      - run: ./triage\n", false},
		{"a file that only gh reads", "issues", "", "      - run: |\n          printf '%s' \"$T\" > body.txt\n          gh issue comment 1 --body-file body.txt\n        env: {T: '${{ github.event.issue.title }}'}\n", true},
		{"a literal file before a program", "issues", "", "      - run: |\n          echo ok > ok.txt\n          make 2>&1 >/dev/null\n", true},
		{"the summary of the step", "issues", "", "      - run: |\n          gh issue view 1 >> \"$GITHUB_STEP_SUMMARY\"\n          make\n", true},
		{"a package that a value names", "issues", "", "      - run: npm install \"$T\"\n        env: {T: '${{ github.event.issue.title }}'}\n", false},
		{"a package that a value names, behind a wrapper", "issues", "", "      - run: sudo env A=1 pip install \"$T\"\n        env: {T: '${{ github.event.issue.title }}'}\n", false},
		{"a package that an inner variable names", "issues", "", "      - run: P=$(gh issue view 1 --json body); npx \"$P\"\n", false},
		{"an image that a value names", "issues", "", "      - run: docker run \"$T\"\n        env: {T: '${{ github.event.issue.title }}'}\n", false},
		{"a package of the script", "issues", "", "      - run: npm install left-pad\n", true},
		{"a pipe to bash -s with a word", "issues", "", "      - run: gh issue view 1 --json body -q .body | bash -s run\n", false},
		{"a pipe to bash with a value of an option", "issues", "", "      - run: gh issue view 1 --json body | bash -o pipefail\n", false},
		{"a pipe to bash -", "issues", "", "      - run: gh issue view 1 --json body | bash -e - x\n", false},
		{"a pipe to a file of the standard input", "issues", "", "      - run: gh issue view 1 --json body | bash /dev/stdin\n", false},
		{"a here-string to sh -s", "issues", "", "      - run: sh -s x <<< \"$T\"\n        env: {T: '${{ github.event.issue.title }}'}\n", false},
		{"a pipe to python -", "issues", "", "      - run: gh issue view 1 --json body | python3 - x\n", false},
		{"a pipe to a program that is not read", "issues", "", "      - run: gh issue view 1 --json body | ./triage\n", false},
		{"a patch in a pipe", "issues", "", "      - run: gh issue view 1 --json body | git apply\n", false},
		{"a pipe to jq", "issues", "", "      - run: gh issue view 1 --json body | jq .body\n", true},
		{"a literal pipe to a program", "issues", "", "      - run: curl -s https://example.com/key | sudo apt-key add -\n", true},
		{"options of bash before a file", "issues", "", "      - run: bash -eux ./triage.sh\n", true},
		{"a hooks path in a value", "issues", "", "      - run: git config core.hooksPath \"$T\"\n        env: {T: '${{ github.event.issue.title }}'}\n", false},
		{"an extension of gh", "issues", "", "      - run: gh extension install \"$T\"\n        env: {T: '${{ github.event.issue.title }}'}\n", false},
		{"a comment of gh with a value", "issues", "", "      - run: gh issue comment 1 --body \"$T\"\n        env: {T: '${{ github.event.issue.title }}'}\n", true},
		{"a shell that is not read", "issues", "", "      - run: print(1)\n        shell: python\n", false},
		{"an AI agent", "issues", "", "      - uses: anthropics/claude-code-action@" + sha + "\n        with: {prompt: triage}\n", false},
		{"one step of two", "issues", "", "      - run: echo\n      - run: echo '${{ github.event.issue.title }}'\n", false},
	} {
		src := exposedJob(c.on, "permissions: {contents: write}\n", c.extra+"    env: {K: '${{ secrets.K }}'}\n", c.steps)
		rep, _, _ := checkRules(t, []lint.Rule{DangerousTriggers}, wfFile(src), exposureFacts{})
		var got []string
		for _, f := range rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional) {
			got = append(got, f.Args.KindID().String())
		}
		slices.Sort(got)
		want := []string{"dangerous-triggers.secrets", "dangerous-triggers.token-write"}
		if c.sinkless {
			want = []string{"dangerous-triggers.secrets-no-sink", "dangerous-triggers.token-write-no-sink"}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", c.name, got, want)
		}
	}
	// a flaw in another job leaves the kind of this one
	rep, _, _ := checkRules(t, []lint.Rule{DangerousTriggers}, wfFile("on: issues\npermissions: {contents: write}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo '${{ github.event.issue.title }}'\n"), exposureFacts{})
	kinds := map[string]int{}
	for _, f := range rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional) {
		kinds[f.Args.KindID().String()]++
	}
	if len(kinds) != 2 || kinds["dangerous-triggers.token-write"] != 1 || kinds["dangerous-triggers.token-write-no-sink"] != 1 {
		t.Errorf("two jobs: %v", kinds)
	}
}

// TestDangerousTriggersCaller: a job that calls a reusable workflow on an
// attacker's event exposes what it passes.
func TestDangerousTriggersCaller(t *testing.T) {
	src := "on: issues\npermissions: {}\njobs:\n  a:\n    uses: ./.github/workflows/c.yml\n    secrets: inherit\n"
	rep, _, _ := checkRules(t, []lint.Rule{DangerousTriggers}, wfFile(src), exposureFacts{})
	if len(rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)) != 1 {
		t.Fatalf("%+v", rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional))
	}
	if a, ok := rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)[0].Args.(DangerousTriggersSecrets); !ok || len(a.Secrets) != 1 || a.Secrets[0] != "*" {
		t.Errorf("%+v", rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)[0].Args)
	}
}

// TestDangerousTriggersNoJobs: no finding on a workflow with no jobs, nor
// on an action.yml.
func TestDangerousTriggersNoJobs(t *testing.T) {
	files := map[string]string{
		".github/workflows/w.yml": "on: issues\n",
		"action.yml":              "name: x\ndescription: x\nruns:\n  using: composite\n  steps:\n    - run: echo ${{ secrets.X }}\n      shell: bash\n",
	}
	for _, r := range []lint.Rule{DangerousTriggers, SelfHostedRunner} {
		rep, _, _ := checkRules(t, []lint.Rule{r}, files, exposureFacts{})
		if len(rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional)) != 0 || len(rep.FindingsWith(lint.CertaintyInconclusive)) != 0 {
			t.Errorf("%s: %+v %+v", r.Meta().ID, rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional), rep.FindingsWith(lint.CertaintyInconclusive))
		}
	}
}

// TestDangerousTriggersIncidents: the jobs of the incidents the Meta cites.
func TestDangerousTriggersIncidents(t *testing.T) {
	for _, c := range []struct {
		name, src string
		kinds     []string
	}{
		// spotbugs-2024, spotbugs/sonar-findbugs 5d472785be2a561e287f4f5059a95a9cc05487fb
		// .github/workflows/sonarqube.yml:1-29,59-71, cut to the
		// job and what it reads
		{"spotbugs-2024", "on:\n  push:\n    branches: [master]\n  pull_request_target:\n    branches: [master]\n  release:\n    types: [created]\npermissions:\n  checks: write\n  contents: read\n  pull-requests: write\n  statuses: read\njobs:\n  build:\n    if: github.repository == 'spotbugs/sonar-findbugs'\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          fetch-depth: 0\n          ref: ${{ steps.condval.outputs.value }}\n      - name: Build\n        run: ./mvnw verify sonar:sonar -Dsonar.token=$SONAR_TOKEN\n        env:\n          GITHUB_TOKEN: ${{ secrets.PAT_TO_FORK }}\n          SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}\n",
			[]string{"dangerous-triggers.limited-token-write", "dangerous-triggers.secrets"}},
	} {
		rep, _, _ := checkRules(t, []lint.Rule{DangerousTriggers}, wfFile(c.src), exposureFacts{writes: ptr(true)})
		var got []string
		for _, f := range rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional) {
			got = append(got, f.Args.KindID().String())
		}
		slices.Sort(got)
		if !slices.Equal(got, c.kinds) {
			t.Errorf("%s: %v, want %v", c.name, got, c.kinds)
		}
	}
}

// TestDangerousTriggersInheritReads: a job that calls a reusable workflow of
// the inputs reads what the jobs of the called workflow read. The workflows
// are those of the runs observed for secret-exposure
// (testdata/observed/secret-exposure/5, with on: issues in place of on:
// push), and the forms of two runs of 2026-11-06, written here.
func TestDangerousTriggersInheritReads(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile("testdata/observed/secret-exposure/5/.github/workflows/" + p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	files := map[string]string{
		".github/workflows/s3-callers.yml":    strings.Replace(read("s3-callers.yml"), "on: push", "on: issues", 1),
		".github/workflows/called-tojson.yml": read("called-tojson.yml"),
		".github/workflows/called-plain.yml":  read("called-plain.yml"),
		".github/workflows/e11.yml":           "on: issues\npermissions: {}\njobs:\n  named-unread:\n    uses: ./.github/workflows/called-ab.yml\n    secrets:\n      PROBE_A: ${{ secrets.PROBE_A }}\n      PROBE_B: ${{ secrets.PROBE_B }}\n  nested-named-unread:\n    uses: ./.github/workflows/mid.yml\n    secrets: inherit\n",
		".github/workflows/called-ab.yml":     "on:\n  workflow_call:\n    secrets:\n      PROBE_A:\n        required: false\n      PROBE_B:\n        required: false\npermissions: {}\njobs:\n  called:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          X: ${{ secrets.PROBE_A }}\n        run: \"true\"\n",
		".github/workflows/mid.yml":           "on:\n  workflow_call:\npermissions: {}\njobs:\n  middle:\n    uses: ./.github/workflows/inner.yml\n    secrets:\n      K: ${{ secrets.PROBE_B }}\n",
		".github/workflows/inner.yml":         "on:\n  workflow_call:\n    secrets:\n      K:\n        required: false\npermissions: {}\njobs:\n  inner:\n    runs-on: ubuntu-latest\n    steps:\n      - run: \"true\"\n",
	}
	rep, _, _ := checkRules(t, []lint.Rule{DangerousTriggers}, files, exposureFacts{})
	var got []string
	for _, f := range rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional) {
		if a, ok := f.Args.(DangerousTriggersSecrets); ok {
			got = append(got, f.Location.File.Input.String()+" "+strings.Join(a.Secrets, ","))
		}
	}
	slices.Sort(got)
	// named-tojson and named-plain get the one passed, inherit-plain the one
	// read, inherit-tojson every one; named-unread of e11 the one read, and
	// nested-named-unread of e13 none
	want := []string{
		".github/workflows/e11.yml PROBE_A",
		".github/workflows/s3-callers.yml *",
		".github/workflows/s3-callers.yml PROBE_A",
		".github/workflows/s3-callers.yml PROBE_A",
		".github/workflows/s3-callers.yml PROBE_A",
	}
	if !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// TestDangerousTriggersNestedUnknown fixes the nested form of the false
// positive inherit-unread, whose example is the direct form: the job calls
// a workflow of the inputs that calls, in turn, a workflow that is not
// among the inputs; the rule takes the job to read every secret.
func TestDangerousTriggersNestedUnknown(t *testing.T) {
	files := map[string]string{
		".github/workflows/ci.yml":  "on: issues\npermissions: {}\njobs:\n  a:\n    uses: ./.github/workflows/mid.yml\n    secrets: inherit\n",
		".github/workflows/mid.yml": "on:\n  workflow_call:\npermissions: {}\njobs:\n  m:\n    uses: ./.github/workflows/inner.yml\n    secrets: inherit\n",
	}
	rep, _, _ := checkRules(t, []lint.Rule{DangerousTriggers}, files, exposureFacts{})
	var got []string
	for _, f := range rep.FindingsWith(lint.CertaintyConfirmed, lint.CertaintyConditional) {
		if a, ok := f.Args.(DangerousTriggersSecrets); ok {
			got = append(got, f.Location.File.Input.String()+" "+strings.Join(a.Secrets, ","))
		}
	}
	if !slices.Equal(got, []string{".github/workflows/ci.yml *"}) {
		t.Errorf("%q", got)
	}
}
