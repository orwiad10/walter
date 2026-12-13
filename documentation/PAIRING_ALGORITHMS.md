# Pairing algorithms

This document describes Walter's current tournament-pairing rules. Standings remain
deterministic for display, but a displayed name order is never used as a pairing
tiebreaker.

## Shared rules

- Standings use match points, opponent match-win percentage (OMW), game-win
  percentage (GW), and opponent game-win percentage (OGW), in that order.
- Players tied on all four values are shuffled within that exact tie region before
  pairings are built. This applies to two-player and Commander Swiss events.
- Before a cut, two players may not be paired again. For Commander, no pod may
  contain two players who shared an earlier pod.
- If no complete legal layout exists, Walter creates no matches and exposes the
  **Hand-pair Round** page to tournament administrators. The page requires every
  active player exactly once and rejects every repeated opponent. It is unavailable
  unless automatic pairing failed.
- A two-player bye is immediately reported as a 2–0 win. An administrator can use
  **Delete Report** on the round page to un-report it before re-pairing the round.
- Draft and Sealed use the same match-pairing rules.

## Awarded byes and odd fields

Staff may record invitational awards for the first one, two or three rounds of a two-player Swiss event. The organizer verifies eligibility. The award is attached to the tournament entry. A player can still draft and must meet any deck submission requirement. Before pairing each round, Walter removes the recipients from the opponent pool and creates completed bye matches for them. Re-pairing uses the same awards. Hand pairing automatically includes awarded entries.

- [MTR Appendix C](https://blogs.magicjudges.org/rules/mtr-appendix-c/) scores each bye as a 2–0 win, three match points and six game points. Opponent averages skip byes.
- [MTR Appendix E](https://blogs.magicjudges.org/rules/mtr-appendix-e/) weights a one-, two- or three-round award as two, four or eight entrants when calculating the recommended number of rounds. Walter applies those counts to its existing round schedule. A round override takes priority.
- If the remaining field is odd, one additional player receives an automatic bye. Later Swiss rounds try the lowest-ranked player without a previous bye first, then other eligible players. A candidate is accepted only if every remaining match can avoid a repeat. Players with prior byes are considered after those without one.

## Cube ownership and linked seats

The designated cube owner takes table 1, seat 1 for the draft, and table 1 in each round in which they participate. The optional exemption moves the owner behind every other automatic bye candidate. If the owner has already faced all available opponents, for example, they can receive the bye. An even field with no legal layout uses hand pairing. An explicit opening award is independent of the exemption.

Linked players draft side by side in one pod. When odd pod sizes would split partners, Walter adjusts the pod sizes within the eight-seat limit. Round opponents are selected before physical table numbers are assigned. Walter places linked matches next to each other when possible. The owner’s table takes precedence. Multiple links involving a single match can make all requests impossible to satisfy. Seating changes preserve cut seeding and bracket progression.

## Swiss and cuts

Round one is random except for the limited-event rules below. Later Swiss rounds
pair down standings while avoiding repeats. Exact tiebreak ties are random rather
than alphabetical.

The first elimination round after a cut is counter-seeded. For example, Top 8 is
`1–8`, `2–7`, `3–6`, and `4–5`; the same first-versus-last rule applies to any
configured cut size. Commander distributes these counter-seeded pairs among
four-player pods. Later cut rounds advance the winners (or all players from a drawn
Commander pod).

## Draft and Sealed

Draft seating is generated before round-one matches. Players are shuffled into
pods of up to eight. For a final pod with fewer than four players, staff can
choose **Evenly distribute low-count pods**. Saved pod sizes persist until
the roster changes, staff redistribute the pods or round one is re-paired.

- With one pod, round one uses big-X/little-X: the first half plays the second half.
- With multiple pods, opponents are selected randomly from different pods until
  that is impossible. Any players left in one pod use big-X/little-X.
- Later Swiss rounds use the normal Swiss rules.
- Draft/Sealed round robin uses the limited round-one rule, then random legal
  opponents who have not played one another.

## Single elimination

- Constructed (including 60-card formats) starts randomly.
- Draft and Sealed use the limited round-one rules above.
- Commander starts with random pods of up to four.
- In later rounds, advancing players are ordered by game record (wins, then fewer
  losses) and then OGW, keeping records such as 2–0, 2–1, and 1–0 together. Exact
  ties are shuffled, and adjacent players (or groups of four for Commander) are paired.
- A Commander pod advances its first-place player. If the pod result is a draw, all
  players in that pod advance.

## Round robin

Two-player round robin uses a randomized rotation so every opponent is encountered
once. Draft and Sealed use their special first round and then random non-repeating
opponents. Commander round robin is not supported.
