# What the demo scripts print, in one style.
# Colour only when stdout is a terminal and NO_COLOR is unset. Times are whole seconds (bash 3.2).

if [[ -t 1 && -z "${NO_COLOR:-}" ]] && tput sgr0 >/dev/null 2>&1; then
  UI_BOLD="$(tput bold)"; UI_DIM="$(tput dim)"; UI_RESET="$(tput sgr0)"
  UI_GREEN="$(tput setaf 2)"; UI_YELLOW="$(tput setaf 3)"; UI_RED="$(tput setaf 1)"
else
  UI_BOLD=""; UI_DIM=""; UI_RESET=""; UI_GREEN=""; UI_YELLOW=""; UI_RED=""
fi

UI_STAGE_N=0
UI_STAGE_T=0     # $SECONDS when it started
UI_OPEN=0        # 1 while the stage line waits for its "ok" or "FAILED"

# End an open stage line, so whatever is printed next starts on its own line.
ui_break() {
  if [[ $UI_OPEN -eq 1 ]]; then printf '\n'; UI_OPEN=2; fi
}

ui_stage() {
  ui_break
  UI_STAGE_N=$((UI_STAGE_N + 1))
  printf '%s[%d] %s%s ... ' "$UI_BOLD" "$UI_STAGE_N" "$1" "$UI_RESET"
  UI_OPEN=1
  # STEP=1: wait for Enter before each stage (walk-throughs); UI_CLOCK is when the 900 s window opened.
  if [[ "${STEP:-0}" == 1 ]]; then
    read -rp "${UI_CLOCK:+($((SECONDS - UI_CLOCK)) s of 900 used) }[Enter] " </dev/tty
    UI_OPEN=2
  fi
  UI_STAGE_T=$SECONDS
}

# Print a stage's result: on its own line if something was printed since the stage began.
_ui_close() {
  local word="$1" colour="$2" took=$((SECONDS - UI_STAGE_T))
  [[ $UI_OPEN -eq 1 ]] || printf '    '
  printf '%s%s%s  %ds' "$colour" "$word" "$UI_RESET" "$took"
  UI_OPEN=0
}

ui_ok() {
  _ui_close ok "$UI_GREEN"
  if [[ -n "${1:-}" ]]; then printf '  %s' "$1"; fi
  printf '\n'
}

ui_fail() {
  _ui_close FAILED "$UI_RED"
  printf '\n'
  local line
  while IFS= read -r line; do printf '    %s%s%s\n' "$UI_RED" "$line" "$UI_RESET"; done <<<"$1"
}

ui_detail() {
  ui_break
  printf '    %s\n' "$*"
}

ui_kv() {
  ui_break
  local key="$1"; shift
  printf '    %-13s%s\n' "$key:" "$*"
}

ui_quiet() {
  local log="$1"; shift
  "$@" >"$log" 2>&1
  local status=$?
  if [[ $status -ne 0 ]]; then
    ui_break
    # the program and its first argument (for `python script.py` the script), not the whole command
    printf '    %s%s exited %d; its output (%s):%s\n' "$UI_DIM" "${1##*/} ${2:-}" "$status" "$log" "$UI_RESET"
    sed 's/^/    | /' "$log"
  fi
  return $status
}

ui_verdict() {
  ui_break
  local outcome="$1" text="${2:-}" colour
  case "$outcome" in
    allow | published | passed) colour="$UI_GREEN" ;;
    restrict | restricted) colour="$UI_YELLOW" ;;
    *) colour="$UI_RED" ;;
  esac
  [[ -n "$outcome" ]] || outcome="nothing recorded"
  printf '\n%s%s%s%s  %s\n' "$UI_BOLD" "$colour" "$(printf '%s' "$outcome" | tr '[:lower:]' '[:upper:]')" "$UI_RESET" "$text"
}
