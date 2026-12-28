package rules

import (
	"slices"

	"github.com/gh-intel/sisakulint/actions/lint"
)

// The forms of an if that the attacker run reads as keeping an attacker
// out, which those it does not count as attackers pass: the rules whose
// events an if filters (the injection rules, the checkout rules,
// dangerous-triggers, artifact-poisoning) declare them.
var (
	insiderAssociationLimit = lint.UndetectedForm{ID: lint.MustUndetectedFormID("insider-association"),
		Text:        "an if that lets in MEMBER or COLLABORATOR by the author_association of the issue, the pull request or the discussion the run is of, which the following pass: a member or a collaborator whose repository role is Read only, who gets, in the run, a token that writes and the secrets, more than what the Read role gives; the account of such a member or collaborator, taken over; and an outsider who becomes a MEMBER with the Read role, in an organization that lets anyone become a member (a bot that invites whoever asks). A member or a collaborator whose role is Triage or above holds a credential that can add a label or write to the repository, which the credential premise assumes no attacker holds. Who is a member, and with what role, is not in the workflow",
		Disposition: lint.Todo(lint.NeedFact)}
	// existingBranchValueLimit is of the values of a pull request that an
	// attacker with no role in the repository is not taken to open
	// (attacker.Table.WritesValue, attacker.Table.KeptExistingBranch).
	existingBranchValueLimit = lint.UndetectedForm{ID: lint.MustUndetectedFormID("existing-branch-value"),
		Text: "a value (such as the title or the body) of a pull request from a branch of the repository, in a run of the linter that adds none of read-member, triage-account and required-reviewer. The first case is a job whose if lets in only such a pull request: github.event.pull_request.head.repo.full_name == github.repository on pull_request_target, or github.event.workflow_run.event == 'pull_request' && github.event.workflow_run.head_repository.full_name == github.repository on workflow_run, where the value is github.event.workflow_run.display_title. The second case is a job on pull_request_review or pull_request_review_comment, where the review that starts the run is of such a pull request. The rule does not take an attacker with no role in the repository to open such a pull request. On 2026-12-28 the web interface of GitHub refused such a pull request of an account with no role in a public repository; the API and a private repository were not tried. The linter assumes, without having seen it on GitHub, that an account that has the read role or the triage role in the repository can open such a pull request and write the title and the body. A run of the linter that adds read-member, triage-account or required-reviewer reports the value. " +
			botPullRequestText,
		Disposition: lint.Todo(lint.NeedFact)}
	// existingBranchAgentLimit and existingBranchActorLimit are of an agent
	// action in a job that only such a pull request starts: the rules of
	// OutsiderRules report it in no run.
	existingBranchAgentLimit = lint.UndetectedForm{ID: lint.MustUndetectedFormID("existing-branch-agent"),
		Text: "a step of an action that runs an AI agent, in a job on pull_request_target whose if lets in only a pull request from a branch of the repository (github.event.pull_request.head.repo.full_name == github.repository), in a run of the linter that adds none of read-member, triage-account and required-reviewer. The rule does not take an attacker with no role in the repository to open such a pull request. On 2026-12-28 the web interface of GitHub refused such a pull request of an account with no role in a public repository; the API and a private repository were not tried. The linter assumes, without having seen it on GitHub, that an account that has the read role or the triage role in the repository can open such a pull request and write the title and the body. The rule reports no Finding, and at most the Inconclusive kind reach-unknown. A run of the linter that adds read-member, triage-account or required-reviewer reports the Finding. " +
			forkSkipText + " " +
			botPullRequestText,
		Disposition: lint.Todo(lint.NeedFact)}
	existingBranchActorLimit = lint.UndetectedForm{ID: lint.MustUndetectedFormID("existing-branch-actor"),
		Text:        "a step of an action that runs an AI agent and does not check the actor, or whose input lets the author of a pull request past the check of the actor, in a job that only a pull request from a branch of the repository starts, or a review that the author writes on such a pull request: a job on pull_request_target whose if is github.event.pull_request.head.repo.full_name == github.repository, or a job on pull_request_review whose step has allowed_non_write_users: ${{ github.event.pull_request.user.login }}. The rule reads an attacker with no role in the repository, in every run of the linter, and does not take such an attacker to open such a pull request. On 2026-12-28 the web interface of GitHub refused such a pull request of an account with no role in a public repository; the API and a private repository were not tried. The linter assumes, without having seen it on GitHub, that an account that has the read role or the triage role in the repository can open such a pull request and write the title and the body.",
		Disposition: lint.Todo(lint.NeedFact)}
)

// existingBranchComparisonLimit is of the rules that read a comparison in
// an if that an outsider gets past.
var existingBranchComparisonLimit = lint.UndetectedForm{ID: lint.MustUndetectedFormID("existing-branch-comparison"),
	Text:        "a comparison in a step or a job that only a pull request from a branch of the repository starts, such as an if of the step in a job on pull_request_target whose if is github.event.pull_request.head.repo.full_name == github.repository. The rule reads an attacker with no role in the repository, in every run of the linter, and does not take such an attacker to open such a pull request, so the rule reports no Finding and nothing Inconclusive. On 2026-12-28 the web interface of GitHub refused such a pull request of an account with no role in a public repository; the API and a private repository were not tried. The linter assumes, without having seen it on GitHub, that an account that has the read role or the triage role in the repository can open such a pull request and write the title and the body.",
	Disposition: lint.Todo(lint.NeedFact)}

// existingBranchAgentValueLimit is existingBranchValueLimit for the rules of
// agent actions.
func existingBranchAgentValueLimit(more string) lint.UndetectedForm {
	f := existingBranchValueLimit
	f.Text += " " + forkSkipText + more
	return f
}

// forkSkipText is what the forms of agent actions say of the step that no
// run reports: isRefusedForkEvent of claude-code-action.
const forkSkipText = "No run of the linter reports a step of claude-code-action on pull_request_target that lets the account past the check of the actor (allowed_non_write_users) and does not set allow_fork_prs to true: the action skips a pull request from a fork, and the rule takes the pull request for one from a fork."

// botPullRequestText is what the forms of a pull request from a branch of
// the repository say of the pull requests of bots.
const botPullRequestText = "Not verified on GitHub: a pull request that a bot opens from a branch of the repository can carry text that a person with no role in the repository wrote, such as release notes that an update tool quotes in the body, or the title of another pull request that a backport tool copies. The rule does not count that text as text that the attacker writes."

// ifLimits are the forms, for the UndetectedForms of those rules.
var ifLimits = []lint.UndetectedForm{insiderAssociationLimit}

// valueIfLimits are ifLimits and the form of an if that lets in only a pull
// request from a branch of the repository, which brings a value of the
// attacker and no code: for the injection rules.
var valueIfLimits = append(slices.Clone(ifLimits), existingBranchValueLimit)
