"""Process exit codes for the purplebox CLI (REQUIREMENTS FR-CLI-3)."""

SUCCESS = 0
USER_ERROR = 1
SAFETY_REFUSAL = 2
LAB_ERROR = 3
UNDETECTED_EXPLOIT = 4  # only with --fail-on-undetected
