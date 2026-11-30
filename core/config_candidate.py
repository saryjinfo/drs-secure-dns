"""Generate isolated BIND candidates from confirmed plans."""

from core.bind_config import render_config


def candidate_from_plan(plan):
    """Accept planning data without authorizing activation."""

    if not isinstance(plan, dict):
        raise ValueError("Invalid configuration plan")

    if plan.get("mode") != "PLAN_ONLY":
        raise ValueError("Unexpected configuration mode")

    if plan.get("installation_authorized") is not False:
        raise ValueError("Installation must remain unauthorized")

    return render_config()


def preview_candidate(plan):
    """Display candidate without writing system files."""

    configuration = candidate_from_plan(plan)

    print("\n=== ISOLATED BIND9 CANDIDATE ===")
    print(configuration)

    print("CANDIDATE GENERATED: LOCAL ONLY")
    print("EXTERNAL CLIENT ACCESS: DISABLED")
    print("DOH ACTIVATION: DEFERRED")
    print("DOT ACTIVATION: DEFERRED")
    print("INSTALLATION AUTHORIZED: NO")
