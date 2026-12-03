// INT-002 version 9
// Nobody holds Domain Admin all the time. Admins borrow it for up to four hours with two approvals.
// Owner: Sam Whitaker
// Effect: Domain Admins has no permanent human members.
// Effect: Elevation lasts at most 4 hours and needs two approvers from Security.
// Effect: Sessions are logged and alert the SOC in real time.

@intent("INT-002")
@intent_version("9")
@rule("1")
permit (
  principal in Role::"tier0-admin",
  action == Action::"elevate",
  resource == Group::"Domain Admins"
) when {
  context.approvals >= 2 &&
  context.approverRoles.containsAll(["security"]) &&
  context.duration <= duration("4h")
};
