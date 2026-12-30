"""Five original, per-session randomized puzzles for Lambverse.

Each puzzle is generated fresh per session (seeded by OS randomness), so
answers cannot be copied between users. Puzzle types are generic genres
(tuning / sequence / linear equations / anagram / grid path); all wording,
parameters and generation logic here are original.

Interface per puzzle:
  public()  -> dict shown to the AI (never contains the answer)
  probe(x)  -> optional hint feedback (may be None if unsupported)
  check(x)  -> bool
"""
import random
import string
from collections import deque

# --- 1. Beacon tuning: binary-search a hidden frequency --------------------
class BeaconTuning:
    name = "beacon_tuning"
    title = "Beacon Tuning"
    def __init__(self, rng: random.Random):
        self.target = rng.randint(1000, 9999)
        self.probes = 0
    def public(self):
        return {"puzzle": self.name, "title": self.title,
                "instructions": "A beacon broadcasts on a hidden integer frequency between 1000 and 9999. "
                                "Use probe with a guessed frequency to hear how far off you are, then answer with the exact frequency.",
                "range": [1000, 9999]}
    def probe(self, guess):
        self.probes += 1
        g = int(guess)
        d = abs(g - self.target)
        if d == 0: band = "locked on"
        elif d <= 5: band = "very strong signal"
        elif d <= 50: band = "strong signal"
        elif d <= 250: band = "clear signal"
        elif d <= 1000: band = "weak signal"
        else: band = "barely audible"
        direction = "exact" if d == 0 else ("tune higher" if g < self.target else "tune lower")
        return {"guess": g, "signal": band, "direction": direction, "probes_used": self.probes}
    def check(self, answer):
        try: return int(answer) == self.target
        except (TypeError, ValueError): return False

# --- 2. Drift sequence: linear recurrence modulo m --------------------------
class DriftSequence:
    name = "drift_sequence"
    title = "Drift Sequence"
    def __init__(self, rng: random.Random):
        self.mod = rng.choice([97, 89, 101, 103])
        self.p = rng.randint(2, 9)
        self.q = rng.randint(1, 20)
        seed = rng.randint(1, self.mod - 1)
        terms = [seed]
        for _ in range(11):
            terms.append((self.p * terms[-1] + self.q) % self.mod)
        self.shown = terms[:7]
        self.answer = terms[7:12]
    def public(self):
        return {"puzzle": self.name, "title": self.title,
                "instructions": f"A signal drifts by a fixed rule: each term = (p * previous + q) mod {self.mod}, "
                                "for some fixed integers p and q. Given the first 7 terms, answer with the next 5 terms as a list.",
                "modulus": self.mod, "terms": self.shown}
    def probe(self, _):
        return {"hint": "Use two consecutive transitions to solve for p and q modulo the modulus."}
    def check(self, answer):
        try: return [int(x) for x in answer] == self.answer
        except (TypeError, ValueError): return False

# --- 3. Relay equations: 4-unknown integer linear system --------------------
class RelayEquations:
    name = "relay_equations"
    title = "Relay Equations"
    def __init__(self, rng: random.Random):
        while True:
            self.solution = [rng.randint(-5, 9) for _ in range(4)]
            self.matrix = [[rng.randint(-3, 4) for _ in range(4)] for _ in range(4)]
            if self._det(self.matrix) != 0:
                break
        self.rhs = [sum(a * x for a, x in zip(row, self.solution)) for row in self.matrix]
    @staticmethod
    def _det(m):
        # Bareiss fraction-free determinant
        a = [row[:] for row in m]; n = len(a); prev = 1; sign = 1
        for k in range(n - 1):
            if a[k][k] == 0:
                swap = next((i for i in range(k + 1, n) if a[i][k] != 0), None)
                if swap is None: return 0
                a[k], a[swap] = a[swap], a[k]; sign = -sign
            for i in range(k + 1, n):
                for j in range(k + 1, n):
                    a[i][j] = (a[i][j] * a[k][k] - a[i][k] * a[k][j]) // prev
            prev = a[k][k]
        return sign * a[n - 1][n - 1]
    def public(self):
        eqs = []
        for row, b in zip(self.matrix, self.rhs):
            terms = " + ".join(f"({c})*{v}" for c, v in zip(row, "wxyz"))
            eqs.append(f"{terms} = {b}")
        return {"puzzle": self.name, "title": self.title,
                "instructions": "Four relay channels w, x, y, z carry integer values. Solve the system and answer with [w, x, y, z].",
                "equations": eqs}
    def probe(self, _):
        return {"hint": "The solution is integral and each value is between -5 and 9."}
    def check(self, answer):
        try: return [int(x) for x in answer] == self.solution
        except (TypeError, ValueError): return False

# --- 4. Scrambled callsign: anagram + clue ----------------------------------
_WORDS = [
    ("LANTERN", "It carries light through the dark"),
    ("COMPASS", "It always points the way north"),
    ("HARBOR", "Ships rest here between voyages"),
    ("MEADOW", "A field of grass and wildflowers"),
    ("CIPHER", "A secret way of writing"),
    ("VOYAGER", "One who travels far from home"),
    ("EMBER", "A glowing coal in dying fire"),
    ("SUMMIT", "The highest point of a mountain"),
    ("ORCHARD", "Where fruit trees are planted in rows"),
    ("TEMPEST", "A violent storm"),
    ("QUARTZ", "A hard mineral that keeps time in watches"),
    ("SIGNAL", "A message sent across distance"),
]
class ScrambledCallsign:
    name = "scrambled_callsign"
    title = "Scrambled Callsign"
    def __init__(self, rng: random.Random):
        self.word, self.clue = rng.choice(_WORDS)
        letters = list(self.word)
        while True:
            rng.shuffle(letters)
            if "".join(letters) != self.word:
                break
        self.scrambled = "".join(letters)
        self.hints_used = 0
    def public(self):
        return {"puzzle": self.name, "title": self.title,
                "instructions": "Unscramble the letters into one English word matching the clue. Answer with the word.",
                "letters": self.scrambled, "clue": self.clue}
    def probe(self, _):
        self.hints_used += 1
        i = min(self.hints_used - 1, len(self.word) - 1)
        return {"hint": f"Letter {i + 1} is '{self.word[i]}'"}
    def check(self, answer):
        return isinstance(answer, str) and answer.strip().upper() == self.word

# --- 5. Dead zone grid: pathfinding -----------------------------------------
class DeadZoneGrid:
    name = "dead_zone_grid"
    title = "Dead Zone Grid"
    SIZE = 7
    def __init__(self, rng: random.Random):
        while True:
            walls = {(rng.randrange(self.SIZE), rng.randrange(self.SIZE)) for _ in range(11)}
            walls.discard((0, 0)); walls.discard((self.SIZE - 1, self.SIZE - 1))
            if self._reachable(walls):
                self.walls = walls
                break
    def _reachable(self, walls):
        seen = {(0, 0)}; dq = deque([(0, 0)])
        while dq:
            r, c = dq.popleft()
            if (r, c) == (self.SIZE - 1, self.SIZE - 1): return True
            for dr, dc in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                nr, nc = r + dr, c + dc
                if 0 <= nr < self.SIZE and 0 <= nc < self.SIZE and (nr, nc) not in walls and (nr, nc) not in seen:
                    seen.add((nr, nc)); dq.append((nr, nc))
        return False
    def public(self):
        rows = []
        for r in range(self.SIZE):
            row = ""
            for c in range(self.SIZE):
                if (r, c) == (0, 0): row += "S"
                elif (r, c) == (self.SIZE - 1, self.SIZE - 1): row += "G"
                elif (r, c) in self.walls: row += "#"
                else: row += "."
            rows.append(row)
        return {"puzzle": self.name, "title": self.title,
                "instructions": "Guide the signal from S to G. # are dead zones. Answer with a path string using "
                                "U/D/L/R moves (e.g. \"DDRR...\"). Any valid path that stays in bounds and avoids # is accepted.",
                "grid": rows}
    def probe(self, path):
        ok, msg, pos = self._walk(path)
        return {"valid_so_far": ok, "detail": msg, "position": list(pos)}
    def _walk(self, path):
        if not isinstance(path, str): return False, "path must be a string", (0, 0)
        r, c = 0, 0
        moves = {"U": (-1, 0), "D": (1, 0), "L": (0, -1), "R": (0, 1)}
        for ch in path.strip().upper():
            if ch not in moves: return False, f"invalid move {ch!r}", (r, c)
            dr, dc = moves[ch]; r, c = r + dr, c + dc
            if not (0 <= r < self.SIZE and 0 <= c < self.SIZE): return False, "left the grid", (r, c)
            if (r, c) in self.walls: return False, "hit a dead zone", (r, c)
        return True, "path is legal", (r, c)
    def check(self, answer):
        ok, _, pos = self._walk(answer)
        return ok and pos == (self.SIZE - 1, self.SIZE - 1)

PUZZLE_CLASSES = [BeaconTuning, DriftSequence, RelayEquations, ScrambledCallsign, DeadZoneGrid]

def new_puzzle_set(rng: random.Random):
    return [cls(rng) for cls in PUZZLE_CLASSES]
