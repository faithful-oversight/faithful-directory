// INT-008 version 3
// Service accounts cannot sign in interactively. A named break-glass account is the only exception, and using it alerts Security.
// Owner: Sam Whitaker
// Effect: Deny interactive and remote interactive logon for service accounts.
// Effect: Break-glass has a sealed password and alerts on use.
// Effect: Drift here becomes a proposed flight, not a ticket.

@intent("INT-008")
@intent_version("3")
@rule("1")
forbid (
  principal is ServiceAccount,
  action == Action::"interactiveLogon",
  resource
) unless { principal.breakGlass };
