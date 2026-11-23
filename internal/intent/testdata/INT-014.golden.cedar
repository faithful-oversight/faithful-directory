// INT-014 version 12
// Help desk may unlock and reset anyone who is not privileged. Resetting a privileged account takes the person's manager and someone in Security.
// Owner: Sam Whitaker
// Effect: Unlock and reset apply to Tier 2 people only.
// Effect: A privileged reset opens a 24-hour approval: manager, then Security.
// Effect: Every reset records this intent's ID and the caller-verification proof.

@intent("INT-014")
@intent_version("12")
@rule("1")
permit (
  principal in Role::"helpdesk",
  action in [Action::"unlock", Action::"reset"],
  resource is Person
) when {
  resource.tier == 2 &&
  context.verified
};

@intent("INT-014")
@intent_version("12")
@rule("2")
permit (
  principal in Role::"helpdesk",
  action == Action::"reset",
  resource is Person
) when {
  resource.tier < 2 &&
  context.approvals >= 2 &&
  context.approverRoles.containsAll(["manager", "security"]) &&
  context.verified
};
