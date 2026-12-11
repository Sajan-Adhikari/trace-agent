# Steps the session scripts share. Each returns non-zero on failure; the caller prints its own message.

# board_answers PORT: the board client's handshake (empty PORT: the only board). Prints why it failed.
board_answers() {
  "$PY" -c 'import sys; sys.path.insert(0, "evidence/signing"); import board
try:
    board.Board(sys.argv[1] or None).close()
except board.BoardError as exc:
    sys.exit(str(exc))' "$1" 2>&1
}

sandbox_ready() {
  for _ in $(seq 1 36); do
    openshell sandbox list 2>/dev/null | grep "$1" | grep -qi ready && return 0
    sleep 5
  done
  openshell sandbox list 2>/dev/null | grep "$1" | grep -qi ready
}
