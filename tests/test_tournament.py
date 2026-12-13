import json
import random
import re
from itertools import product

from sqlalchemy import select
from sqlalchemy.dialects import mysql

from app.app import db
from app.models import Tournament, User, TournamentPlayer, Role, Round, Match, MatchResult, Venue, SiteLog, TournamentLog
from app.pairing import (
    _big_x_little_x_pairs,
    pair_round,
    compute_standings,
    draft_seating_tables,
    _balanced_draft_pod_sizes,
    seeded_cut_pairs,
    seeded_cut_pods,
    pairing_order_from_standings,
    reroll_pairing_randomness,
)
from datetime import datetime


def test_my_tournaments_query_uses_mysql_portable_null_ordering():
    statement = (
        select(TournamentPlayer)
        .join(Tournament)
        .filter(TournamentPlayer.user_id == 1)
        .order_by(Tournament.start_time.is_(None), Tournament.start_time.desc(), Tournament.created_at.desc())
    )

    compiled = str(statement.compile(dialect=mysql.dialect()))

    assert 'NULLS LAST' not in compiled
    assert 'tournament.start_time IS NULL' in compiled


def test_round_page_limits_players_and_offers_opt_in_inline_reporting(client, session):
    user_role = session.query(Role).filter_by(name='user').one()
    manager_role = session.query(Role).filter_by(name='manager').one()
    players = [User(email=f'round-player-{i}@example.com', name=f'Round Player {i}', role=user_role)
               for i in range(4)]
    for player in players:
        player.set_password('secret')
    manager = User(email='round-manager@example.com', name='Round Manager', role=manager_role,
                   inline_match_reporting=True)
    manager.set_password('secret')
    tournament = Tournament(name='Private Round', format='Constructed')
    session.add_all([*players, manager, tournament])
    session.flush()
    entries = [TournamentPlayer(tournament=tournament, user=player) for player in players]
    session.add(TournamentPlayer(tournament=tournament, user=manager))
    session.add_all(entries)
    session.flush()
    round_one = Round(tournament=tournament, number=1)
    session.add(round_one)
    session.flush()
    session.add_all([
        Match(round=round_one, player1=entries[0], player2=entries[1], table_number=1),
        Match(round=round_one, player1=entries[2], player2=entries[3], table_number=2),
    ])
    session.commit()

    with client:
        client.post('/login', data={'email': players[0].email, 'password': 'secret'})
        player_page = client.get(f'/t/{tournament.id}/round/{round_one.id}').get_data(as_text=True)
        client.get('/logout')
        client.post('/login', data={'email': manager.email, 'password': 'secret'})
        manager_page = client.get(f'/t/{tournament.id}/round/{round_one.id}').get_data(as_text=True)

    assert 'Round Player 0' in player_page and 'Round Player 1' in player_page
    assert 'Round Player 2' not in player_page and 'Round Player 3' not in player_page
    assert all(player.name in manager_page for player in players)
    assert manager_page.count('class="inline-result-form"') == 2
    assert 'name="p1_wins"' in manager_page
    assert 'name="p2_wins"' in manager_page
    assert manager_page.count('name="p1_wins"') == 2
    assert manager_page.count('name="p2_wins"') == 2
    assert 'data-loss-input' not in manager_page
    assert manager_page.count('name="draws"') == 2
    assert manager_page.count('inline-result-save') == 2
    assert manager_page.count('name="drop_p1"') == 2
    assert manager_page.count('name="drop_p2"') == 2
    assert "event.preventDefault()" in manager_page


def test_inline_reporting_saves_json_and_can_drop_any_player(client, session):
    user_role = session.query(Role).filter_by(name='user').one()
    manager_role = session.query(Role).filter_by(name='manager').one()
    first = User(email='inline-first@example.com', name='Inline First', role=user_role)
    second = User(email='inline-second@example.com', name='Inline Second', role=user_role)
    manager = User(email='inline-manager@example.com', name='Inline Manager', role=manager_role,
                   inline_match_reporting=True)
    for user in (first, second, manager):
        user.set_password('secret')
    tournament = Tournament(name='Inline Event', format='Constructed')
    session.add_all([first, second, manager, tournament])
    session.flush()
    first_entry = TournamentPlayer(tournament=tournament, user=first)
    second_entry = TournamentPlayer(tournament=tournament, user=second)
    session.add_all([first_entry, second_entry])
    round_one = Round(tournament=tournament, number=1)
    session.add(round_one)
    session.flush()
    match = Match(round=round_one, player1=first_entry, player2=second_entry, table_number=1)
    session.add(match)
    session.commit()

    with client:
        client.post('/login', data={'email': manager.email, 'password': 'secret'})
        response = client.post(
            f'/match/{match.id}',
            data={'p1_wins': '2', 'p2_wins': '1', 'draws': '1', 'drop_p2': '1'},
            headers={'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest'},
        )

    assert response.status_code == 200
    assert response.json == {
        'saved': True,
        'match_id': match.id,
        'result_summary': '2-1 (Draws 1)',
        'dropped_user_ids': [second.id],
    }
    session.refresh(match)
    session.refresh(second_entry)
    assert match.completed is True
    assert (match.result.player1_wins, match.result.player2_wins, match.result.draws) == (2, 1, 1)
    assert second_entry.dropped is True


def test_tournament_create_pairing_standings(session):
    role_user = session.query(Role).filter_by(name='user').first()
    # create tournament
    t = Tournament(name='Test Event', format='Constructed')
    session.add(t)
    session.commit()

    # add players
    players = []
    for i in range(2):
        u = User(email=f'p{i}@ex.com', name=f'P{i}', role=role_user)
        session.add(u)
        session.commit()
        tp = TournamentPlayer(tournament_id=t.id, user_id=u.id)
        session.add(tp)
        session.commit()
        players.append(tp)

    # round 1 pairing
    r1 = Round(tournament_id=t.id, number=1)
    session.add(r1)
    session.commit()
    matches = pair_round(t, r1, session)
    assert len(matches) == 1

    # record a result
    m = matches[0]
    res = MatchResult(player1_wins=2, player2_wins=0)
    m.result = res
    m.completed = True
    session.commit()

    standings = compute_standings(t, session)
    points = [row['points'] for row in standings]
    assert sorted(points) == [0, 3]

    # delete tournament
    session.delete(t)
    session.commit()
    assert session.query(Tournament).count() == 0


def test_round_robin_pairings_unique(session):
    role_user = session.query(Role).filter_by(name='user').first()
    t = Tournament(name='Round Robin Event', format='Constructed', pairing_type='round_robin')
    session.add(t)
    session.commit()

    for i in range(4):
        u = User(email=f'rr{i}@ex.com', name=f'RR{i}', role=role_user)
        session.add(u)
        session.commit()
        tp = TournamentPlayer(tournament_id=t.id, user_id=u.id)
        session.add(tp)
        session.commit()

    seen_pairs = set()
    total_rounds = 3
    for rnd in range(1, total_rounds + 1):
        r = Round(tournament_id=t.id, number=rnd)
        session.add(r)
        session.commit()
        matches = pair_round(t, r, session)
        assert matches
        for m in matches:
            if m.player2_id is None:
                continue
            pair = frozenset({m.player1_id, m.player2_id})
            assert pair not in seen_pairs
            seen_pairs.add(pair)


def test_repair_rerolls_persisted_round_robin_random_order(session):
    tournament = Tournament(name='Re-roll Event', format='Constructed', pairing_type='round_robin',
                            pairing_options=json.dumps({'round_robin_order': [1, 2], 'other': True}))
    round_one = Round(tournament=tournament, number=1)
    session.add_all([tournament, round_one])
    session.commit()

    reroll_pairing_randomness(tournament, round_one, session)

    state = json.loads(tournament.pairing_options)
    assert 'round_robin_order' not in state
    assert state['other'] is True


def test_admin_can_delete_match_result_before_next_round(client, session):
    admin_role = session.query(Role).filter_by(name='admin').one()
    user_role = session.query(Role).filter_by(name='user').one()
    admin = User(email='delete-result@example.com', name='Result Admin', role=admin_role, is_admin=True)
    admin.set_password('secret')
    users = [User(email=f'delete-player-{i}@example.com', name=f'Player {i}', role=user_role) for i in range(2)]
    tournament = Tournament(name='Delete Result Event', format='Constructed')
    session.add_all([admin, tournament, *users])
    session.flush()
    entries = [TournamentPlayer(tournament=tournament, user=user) for user in users]
    session.add_all(entries)
    session.flush()
    round_one = Round(tournament=tournament, number=1)
    session.add(round_one)
    session.flush()
    result = MatchResult(player1_wins=2, player2_wins=1)
    match = Match(round=round_one, player1=entries[0], player2=entries[1], table_number=1,
                  completed=True, result=result)
    session.add(match)
    session.commit()
    match_id = match.id
    result_id = result.id
    round_id = round_one.id
    player_ids = (match.player1_id, match.player2_id)

    with client:
        client.post('/login', data={'email': admin.email, 'password': 'secret'})
        response = client.post(f'/match/{match.id}/result/delete', follow_redirects=True)
        assert response.status_code == 200
        preserved_match = session.get(Match, match_id)
        assert preserved_match is not None
        assert preserved_match.round_id == round_id
        assert (preserved_match.player1_id, preserved_match.player2_id) == player_ids
        assert preserved_match.completed is False
        assert preserved_match.result is None
        assert session.get(MatchResult, result_id) is None


def test_tournament_start_time(session):
    start = datetime(2024, 1, 1, 10, 0)
    t = Tournament(name='Start Event', format='Constructed', start_time=start)
    session.add(t)
    session.commit()
    fetched = session.get(Tournament, t.id)
    assert fetched.start_time == start


def test_swiss_pairings_avoid_repeats(session):
    role_user = session.query(Role).filter_by(name='user').first()
    t = Tournament(name='Swiss Event', format='Constructed')
    session.add(t)
    session.commit()

    random.seed(123)

    for i in range(4):
        u = User(email=f'swiss{i}@ex.com', name=f'Swiss{i}', role=role_user)
        session.add(u)
        session.commit()
        tp = TournamentPlayer(tournament_id=t.id, user_id=u.id)
        session.add(tp)
        session.commit()

    r1 = Round(tournament_id=t.id, number=1)
    session.add(r1)
    session.commit()
    matches_r1 = pair_round(t, r1, session)
    assert len(matches_r1) == 2
    first_round_pairs = {
        frozenset({m.player1_id, m.player2_id})
        for m in matches_r1
        if m.player2_id is not None
    }

    # winners win 2-0 to avoid draws
    for match in matches_r1:
        result = MatchResult(player1_wins=2, player2_wins=0)
        match.result = result
        match.completed = True
    session.commit()

    r2 = Round(tournament_id=t.id, number=2)
    session.add(r2)
    session.commit()
    matches_r2 = pair_round(t, r2, session)
    assert len(matches_r2) == 2
    for match in matches_r2:
        if match.player2_id is None:
            continue
        pair = frozenset({match.player1_id, match.player2_id})
        assert pair not in first_round_pairs


def test_swiss_32_players_all_round_result_combinations(session):
    role_user = session.query(Role).filter_by(name='user').first()
    tournament = Tournament(name='Swiss 32 Combo Event', format='Constructed')
    session.add(tournament)
    session.commit()

    random.seed(2026)

    for i in range(32):
        user = User(email=f'combo32_{i}@ex.com', name=f'Combo32_{i}', role=role_user)
        session.add(user)
        session.commit()
        session.add(TournamentPlayer(tournament_id=tournament.id, user_id=user.id))
        session.commit()

    total_rounds = 5
    round_matches = {}
    for round_number in range(1, total_rounds + 1):
        rnd = Round(tournament_id=tournament.id, number=round_number)
        session.add(rnd)
        session.commit()
        matches = pair_round(tournament, rnd, session)
        assert len(matches) == 16
        round_matches[round_number] = matches

        for match in matches:
            match.result = MatchResult(player1_wins=2, player2_wins=0)
            match.completed = True
        session.commit()

    for choices in product((0, 1), repeat=total_rounds):
        for round_number, player1_wins in enumerate(choices, start=1):
            for match in round_matches[round_number]:
                if player1_wins:
                    match.result = MatchResult(player1_wins=2, player2_wins=0)
                else:
                    match.result = MatchResult(player1_wins=0, player2_wins=2)
                match.completed = True
        session.commit()

        standings = compute_standings(tournament, session)
        assert len(standings) == 32
        assert all(0 <= row['points'] <= 15 for row in standings)

def test_swiss_no_second_bye_when_alternative_exists(session):
    role_user = session.query(Role).filter_by(name='user').first()
    t = Tournament(name='Swiss Bye Event', format='Constructed')
    session.add(t)
    session.commit()

    random.seed(7)
    players = []
    for i in range(5):
        u = User(email=f'bye{i}@ex.com', name=f'Bye{i}', role=role_user)
        session.add(u)
        session.commit()
        tp = TournamentPlayer(tournament_id=t.id, user_id=u.id)
        session.add(tp)
        session.commit()
        players.append(tp)

    bye_counts = {tp.id: 0 for tp in players}
    for rnd in range(1, 3):
        r = Round(tournament_id=t.id, number=rnd)
        session.add(r)
        session.commit()
        matches = pair_round(t, r, session)
        for m in matches:
            if m.player2_id is None:
                bye_counts[m.player1_id] += 1
            else:
                m.result = MatchResult(player1_wins=2, player2_wins=0)
                m.completed = True
        session.commit()

    assert max(bye_counts.values()) == 1


def test_swiss_all_unique_until_cut_then_repeat_allowed(session):
    role_user = session.query(Role).filter_by(name='user').first()
    t = Tournament(name='Swiss Cut Event', format='Constructed', cut='top4', rounds_override=2)
    session.add(t)
    session.commit()

    random.seed(21)
    for i in range(4):
        u = User(email=f'cut{i}@ex.com', name=f'Cut{i}', role=role_user)
        session.add(u)
        session.commit()
        tp = TournamentPlayer(tournament_id=t.id, user_id=u.id)
        session.add(tp)
        session.commit()

    seen_pairs = set()
    for rnd in range(1, 4):
        r = Round(tournament_id=t.id, number=rnd)
        session.add(r)
        session.commit()
        matches = pair_round(t, r, session)

        for m in matches:
            if m.player2_id is None:
                continue
            pair = frozenset({m.player1_id, m.player2_id})
            if rnd <= 2:
                assert pair not in seen_pairs
            seen_pairs.add(pair)
            m.result = MatchResult(player1_wins=2, player2_wins=0)
            m.completed = True
        session.commit()


def _add_tournament_players(session, tournament, count, prefix):
    role_user = session.query(Role).filter_by(name='user').first()
    players = []
    for i in range(count):
        user = User(email=f'{prefix}{i}@ex.com', name=f'{prefix}{i}', role=role_user)
        session.add(user)
        session.commit()
        player = TournamentPlayer(tournament_id=tournament.id, user_id=user.id)
        session.add(player)
        session.commit()
        players.append(player)
    return players


def test_big_x_little_x_uses_greatest_ring_distance_for_every_pod_size_through_eight():
    expected = {
        1: [(0, None)],
        2: [(0, 1)],
        3: [(0, 1), (2, None)],
        4: [(0, 2), (1, 3)],
        5: [(0, 2), (1, 3), (4, None)],
        6: [(0, 3), (1, 4), (2, 5)],
        7: [(0, 3), (1, 4), (2, 5), (6, None)],
        8: [(0, 4), (1, 5), (2, 6), (3, 7)],
    }

    for player_count, pairs in expected.items():
        assert _big_x_little_x_pairs(list(range(player_count))) == pairs


def test_draft_round_one_uses_big_x_little_x_from_saved_seating(session):
    tournament = Tournament(name='Draft Seating Event', format='Draft')
    session.add(tournament)
    session.commit()
    players = _add_tournament_players(session, tournament, 8, 'draftseat')
    tournament.pairing_options = json.dumps({'draft_seating': [[player.id for player in players]]})
    session.commit()

    rnd = Round(tournament_id=tournament.id, number=1)
    session.add(rnd)
    session.commit()

    matches = pair_round(tournament, rnd, session)
    pairs = [(match.player1_id, match.player2_id) for match in sorted(matches, key=lambda m: m.table_number)]

    assert pairs == [
        (players[0].id, players[4].id),
        (players[1].id, players[5].id),
        (players[2].id, players[6].id),
        (players[3].id, players[7].id),
    ]


def test_draft_round_one_uses_big_x_little_x_for_each_pod_with_partial_pod(session):
    tournament = Tournament(name='Partial Pod Draft Event', format='Draft')
    session.add(tournament)
    session.commit()
    players = _add_tournament_players(session, tournament, 15, 'draftpartial')
    tournament.pairing_options = json.dumps({
        'draft_seating': [
            [player.id for player in players[:8]],
            [player.id for player in players[8:]],
        ]
    })
    session.commit()
    rnd = Round(tournament_id=tournament.id, number=1)
    session.add(rnd)
    session.commit()

    matches = pair_round(tournament, rnd, session)
    pairs = [(match.player1_id, match.player2_id) for match in sorted(matches, key=lambda m: m.table_number)]

    assert pairs == [
        (players[0].id, players[4].id),
        (players[1].id, players[5].id),
        (players[2].id, players[6].id),
        (players[3].id, players[7].id),
        (players[8].id, players[11].id),
        (players[9].id, players[12].id),
        (players[10].id, players[13].id),
        (players[14].id, None),
    ]


def test_draft_round_one_pairs_randomly_across_complete_pods(session):
    tournament = Tournament(name='Multi Pod Draft Event', format='Draft')
    session.add(tournament)
    session.commit()
    players = _add_tournament_players(session, tournament, 24, 'draftmultipod')
    pods = [players[:8], players[8:16], players[16:]]
    tournament.pairing_options = json.dumps({
        'draft_seating': [[player.id for player in pod] for pod in pods]
    })
    session.commit()

    rnd = Round(tournament_id=tournament.id, number=1)
    session.add(rnd)
    session.commit()

    random.seed(12)
    matches = pair_round(tournament, rnd, session)
    pod_by_player = {
        player.id: pod_index
        for pod_index, pod in enumerate(pods)
        for player in pod
    }

    assert len(matches) == 12
    assert all(pod_by_player[match.player1_id] != pod_by_player[match.player2_id] for match in matches)


def test_sealed_round_one_randomizes_before_big_x_little_x(session, monkeypatch):
    tournament = Tournament(name='Small Sealed Event', format='Sealed')
    session.add(tournament)
    session.commit()
    players = _add_tournament_players(session, tournament, 7, 'sealedpairing')

    shuffle_calls = []

    def reverse_order(values):
        shuffle_calls.append([player.id for player in values])
        values.reverse()

    monkeypatch.setattr(random, 'shuffle', reverse_order)

    rnd = Round(tournament_id=tournament.id, number=1)
    session.add(rnd)
    session.commit()

    matches = pair_round(tournament, rnd, session)
    pairs = [(match.player1_id, match.player2_id) for match in sorted(matches, key=lambda m: m.table_number)]

    assert shuffle_calls == [[player.id for player in players]]
    assert pairs == [
        (players[6].id, players[3].id),
        (players[5].id, players[2].id),
        (players[4].id, players[1].id),
        (players[0].id, None),
    ]


def test_constructed_round_one_is_reshuffled_when_repaired(session, monkeypatch):
    tournament = Tournament(name='Re-paired Constructed Event', format='Constructed')
    session.add(tournament)
    session.commit()
    players = _add_tournament_players(session, tournament, 4, 'constructedrepair')
    rnd = Round(tournament_id=tournament.id, number=1)
    session.add(rnd)
    session.commit()

    shuffle_count = 0

    def distinct_shuffle(values):
        nonlocal shuffle_count
        shuffle_count += 1
        if shuffle_count == 1:
            values.reverse()
        else:
            values.append(values.pop(0))

    monkeypatch.setattr(random, 'shuffle', distinct_shuffle)

    first_matches = pair_round(tournament, rnd, session)
    first_pairs = {
        frozenset((match.player1_id, match.player2_id))
        for match in first_matches
    }
    for match in first_matches:
        session.delete(match)
    session.commit()

    reroll_pairing_randomness(tournament, rnd, session)
    second_matches = pair_round(tournament, rnd, session)
    second_pairs = {
        frozenset((match.player1_id, match.player2_id))
        for match in second_matches
    }

    assert shuffle_count == 2
    assert first_pairs != second_pairs
    assert set().union(*second_pairs) == {player.id for player in players}


def test_draft_seating_is_persisted_for_round_one_pairings(session):
    tournament = Tournament(name='Persisted Draft Seating Event', format='Draft')
    session.add(tournament)
    session.commit()
    _add_tournament_players(session, tournament, 8, 'draftpersist')

    random.seed(99)
    seating = draft_seating_tables(tournament, session)
    saved_seating = [[player.id for player in table] for table in seating]
    session.commit()

    rnd = Round(tournament_id=tournament.id, number=1)
    session.add(rnd)
    session.commit()
    matches = pair_round(tournament, rnd, session)
    pairs = [(match.player1_id, match.player2_id) for match in sorted(matches, key=lambda m: m.table_number)]

    table = saved_seating[0]
    assert pairs == [
        (table[0], table[4]),
        (table[1], table[5]),
        (table[2], table[6]),
        (table[3], table[7]),
    ]
    assert json.loads(tournament.pairing_options)['draft_seating'] == saved_seating


def test_seeded_cut_pairs_first_against_last():
    seeds = list(range(1, 9))

    assert seeded_cut_pairs(seeds) == [(1, 8), (2, 7), (3, 6), (4, 5)]


def test_seeded_commander_cut_pods_preserve_counter_seed_matches():
    seeds = list(range(1, 9))

    assert seeded_cut_pods(seeds) == [[1, 8, 3, 6], [2, 7, 4, 5]]


def test_pairing_order_randomizes_only_exact_ties(monkeypatch):
    players = list(range(4))
    rows = [
        {'tp': players[0], 'points': 6, 'omw': .5, 'gw': .6, 'ogw': .4},
        {'tp': players[1], 'points': 3, 'omw': .5, 'gw': .6, 'ogw': .4},
        {'tp': players[2], 'points': 3, 'omw': .5, 'gw': .6, 'ogw': .4},
        {'tp': players[3], 'points': 0, 'omw': .8, 'gw': .9, 'ogw': .9},
    ]
    monkeypatch.setattr(random, 'shuffle', lambda values: values.reverse())

    assert pairing_order_from_standings(rows) == [0, 2, 1, 3]


def test_draft_remainder_creates_a_pod_of_no_more_than_eight(session):
    tournament = Tournament(name='Remainder Draft', format='Draft')
    session.add(tournament)
    session.commit()
    _add_tournament_players(session, tournament, 18, 'draftremainder')

    tables = draft_seating_tables(tournament, session)

    assert list(map(len, tables)) == [8, 8, 2]


def test_low_count_draft_pods_can_be_evenly_redistributed(session):
    tournament = Tournament(name='Balanced Draft', format='Draft')
    session.add(tournament)
    session.commit()
    _add_tournament_players(session, tournament, 19, 'draftbalance')

    tables = draft_seating_tables(tournament, session, rebalance=True)

    assert list(map(len, tables)) == [6, 6, 7]
    assert all(len(table) <= 8 for table in tables)


def test_large_draft_redistribution_preserves_full_pods():
    assert _balanced_draft_pod_sizes(91) == ([8] * 10) + [6, 5]
    assert _balanced_draft_pod_sizes(11) == [6, 5]


def test_pair_round_automatically_reports_bye(session):
    tournament = Tournament(name='Automatic Bye', format='Constructed')
    session.add(tournament)
    session.commit()
    _add_tournament_players(session, tournament, 3, 'automaticbye')
    rnd = Round(tournament=tournament, number=1)
    session.add(rnd)
    session.commit()

    bye = next(match for match in pair_round(tournament, rnd, session) if match.player2_id is None)

    assert bye.completed is True
    assert (bye.result.player1_wins, bye.result.player2_wins) == (2, 0)

def test_bulk_register_creates_new_accounts_only(client, session):
    manager_role = session.query(Role).filter_by(name='manager').one()
    user_role = session.query(Role).filter_by(name='user').one()
    manager = User(email='manager-bulk@example.com', name='Bulk Manager', role=manager_role)
    manager.set_password('secret')
    existing_one = User(email='existing1@example.com', name='Existing One', role=user_role)
    existing_two = User(email='existing2@example.com', name='Existing Two', role=user_role)
    tournament = Tournament(name='Bulk Add Event', format='Constructed')
    session.add_all([manager, existing_one, existing_two, tournament])
    session.commit()

    with client:
        assert client.post('/login', data={'email': manager.email, 'password': 'secret'}).status_code == 302
        response = client.post(
            '/admin/bulk-register',
            data={
                'tournament_id': str(tournament.id),
                'existing_user_ids': [str(existing_one.id), str(existing_two.id)],
                'first_name': ['New', 'Second'],
                'last_name': ['Person', 'Player'],
                'email': [' New@Example.com ', 'second@example.com'],
            },
            follow_redirects=True,
        )

    assert response.status_code == 200
    tournament_player_ids = {
        entry.user_id
        for entry in session.query(TournamentPlayer).filter_by(tournament_id=tournament.id).all()
    }
    assert existing_one.id not in tournament_player_ids
    assert existing_two.id not in tournament_player_ids
    new_user = session.query(User).filter_by(name='New Person').one()
    other = session.query(User).filter_by(email='second@example.com').one()
    assert tournament_player_ids == {new_user.id, other.id}
    assert (new_user.first_name, new_user.last_name, new_user.email) == ('New', 'Person', 'new@example.com')
    assert new_user.password_setup and other.password_setup
    assert not new_user.password_hash and not other.password_hash
    assert b'existing_user_ids' not in response.data
    assert b'Add player' in response.data


def test_bulk_edit_tournament_controls_stay_bound_to_bulk_form(client, session):
    bulk_role = Role(
        name='bulk form manager',
        permissions=json.dumps({'accounts.authenticate': True, 'tournaments.bulk_manage': True, 'tournaments.manage': True}),
        level=100,
    )
    user = User(email='bulk-form-manager@example.com', name='Bulk Form Manager', role=bulk_role)
    user.set_password('secret')
    tournament = Tournament(name='Bulk Form Event', format='Modern')
    venue = Venue(name='Bulk Form Venue')
    session.add_all([bulk_role, user, tournament, venue])
    session.commit()

    with client:
        assert client.post('/login', data={'email': user.email, 'password': 'secret'}).status_code == 302
        response = client.get('/')

    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert 'id="bulk-tournament-form"' in html
    assert 'name="bulk_action" required' in html
    assert 'name="bulk_venue_id"' not in html
    assert 'Venue assignment is managed from each venue page.' in html
    assert f'name="tournament_ids" value="{tournament.id}"' in html
    assert html.index('<form id="bulk-tournament-form"') < html.index('<ul class="cards">')
    assert html.index('<ul class="cards">') < html.index('</form>', html.index('<ul class="cards">'))



def test_tournament_manager_can_bulk_add_tournament_to_venue(client, session):
    manager_role = session.query(Role).filter_by(name='manager').one()
    user = User(email='manager-bulk-venue@example.com', name='Manager Bulk Venue', role=manager_role)
    user.set_password('secret')
    tournament = Tournament(name='Manager Bulk Venue Event', format='Modern')
    venue = Venue(name='Manager Bulk Venue')
    session.add_all([user, tournament, venue])
    session.commit()

    with client:
        assert client.post('/login', data={'email': user.email, 'password': 'secret'}).status_code == 302
        page = client.get(f'/admin/venues/{venue.id}')
        response = client.post(
            f'/admin/venues/{venue.id}/tournaments/bulk-add',
            data={
                'tournament_ids': [str(tournament.id)],
            },
        )

    html = page.get_data(as_text=True)
    assert page.status_code == 200
    assert 'Bulk Add Tournaments' in html
    assert f'name="tournament_ids" value="{tournament.id}"' in html
    assert html.count('<details class="panel-card venue-collapsible">') == 5
    assert '<details class="panel-card venue-collapsible" open' not in html
    assert 'Venue Assets' not in html
    section_titles = [
        'Venue Details',
        'Amenities',
        f'Tournaments at {venue.name}',
        'Venue Staff',
        'Bulk Add Tournaments',
    ]
    assert [html.index(title) for title in section_titles] == sorted(html.index(title) for title in section_titles)
    assert response.status_code == 302
    assert response.location == f'/admin/venues/{venue.id}'
    session.expire_all()
    assert session.get(Tournament, tournament.id).venue_id == venue.id

def test_bulk_edit_tournaments_adds_selected_tournament_to_venue(client, session):
    bulk_role = Role(
        name='bulk venue manager',
        permissions=json.dumps({'accounts.authenticate': True, 'tournaments.bulk_manage': True, 'venues.manage': True}),
        level=100,
    )
    user = User(email='bulk-venue-manager@example.com', name='Bulk Venue Manager', role=bulk_role)
    user.set_password('secret')
    tournament = Tournament(name='Bulk Venue Event', format='Modern')
    venue = Venue(name='Bulk Venue')
    session.add_all([bulk_role, user, tournament, venue])
    session.commit()

    with client:
        assert client.post('/login', data={'email': user.email, 'password': 'secret'}).status_code == 302
        response = client.post(
            f'/admin/venues/{venue.id}/tournaments/bulk-add',
            data={
                'tournament_ids': [str(tournament.id)],
            },
        )

    assert response.status_code == 302
    assert response.location == f'/admin/venues/{venue.id}'
    session.expire_all()
    assert session.get(Tournament, tournament.id).venue_id == venue.id


def test_bulk_edit_tournaments_adds_multiple_unique_tournaments_to_venue(client, session):
    bulk_role = Role(
        name='bulk multi venue manager',
        permissions=json.dumps({'accounts.authenticate': True, 'tournaments.bulk_manage': True, 'venues.manage': True}),
        level=100,
    )
    user = User(email='bulk-multi-venue-manager@example.com', name='Bulk Multi Venue Manager', role=bulk_role)
    user.set_password('secret')
    first = Tournament(name='Bulk Venue Event One', format='Modern')
    second = Tournament(name='Bulk Venue Event Two', format='Legacy')
    venue = Venue(name='Bulk Multi Venue')
    session.add_all([bulk_role, user, first, second, venue])
    session.commit()

    with client:
        assert client.post('/login', data={'email': user.email, 'password': 'secret'}).status_code == 302
        response = client.post(
            f'/admin/venues/{venue.id}/tournaments/bulk-add',
            data={
                'tournament_ids': [str(first.id), str(second.id)],
            },
        )

    assert response.status_code == 302
    assert response.location == f'/admin/venues/{venue.id}'
    session.expire_all()
    assert session.get(Tournament, first.id).venue_id == venue.id
    assert session.get(Tournament, second.id).venue_id == venue.id


def test_bulk_edit_tournaments_ignores_duplicate_tournament_ids(client, session):
    bulk_role = Role(
        name='bulk duplicate venue manager',
        permissions=json.dumps({'accounts.authenticate': True, 'tournaments.bulk_manage': True, 'venues.manage': True}),
        level=100,
    )
    user = User(email='bulk-duplicate-venue-manager@example.com', name='Bulk Duplicate Venue Manager', role=bulk_role)
    user.set_password('secret')
    tournament = Tournament(name='Bulk Duplicate Venue Event', format='Modern')
    venue = Venue(name='Bulk Duplicate Venue')
    session.add_all([bulk_role, user, tournament, venue])
    session.commit()

    with client:
        assert client.post('/login', data={'email': user.email, 'password': 'secret'}).status_code == 302
        response = client.post(
            f'/admin/venues/{venue.id}/tournaments/bulk-add',
            data={
                'tournament_ids': [str(tournament.id), str(tournament.id), str(tournament.id)],
            },
        )

    assert response.status_code == 302
    assert response.location == f'/admin/venues/{venue.id}'
    session.expire_all()
    assert session.get(Tournament, tournament.id).venue_id == venue.id



def test_venue_bulk_add_keeps_assignment_when_audit_logging_fails(client, session, monkeypatch):
    admin_role = session.query(Role).filter_by(name='admin').one()
    admin = User(
        email='bulk-log-failure-admin@example.com',
        name='Bulk Log Failure Admin',
        role=admin_role,
        is_admin=True,
    )
    admin.set_password('secret')
    tournament = Tournament(name='Audit Failure Venue Event', format='Modern')
    venue = Venue(name='Audit Failure Venue')
    session.add_all([admin, tournament, venue])
    session.commit()

    original_add = db.session.add

    def fail_on_audit_log(instance):
        if isinstance(instance, (SiteLog, TournamentLog)):
            raise RuntimeError('simulated audit log failure')
        return original_add(instance)

    with client:
        assert client.post('/login', data={'email': admin.email, 'password': 'secret'}).status_code == 302
        monkeypatch.setattr(db.session, 'add', fail_on_audit_log)
        response = client.post(
            f'/admin/venues/{venue.id}/tournaments/bulk-add',
            data={
                'tournament_ids': [str(tournament.id)],
            },
        )

    assert response.status_code == 302
    assert response.location == f'/admin/venues/{venue.id}'
    session.expire_all()
    assert session.get(Tournament, tournament.id).venue_id == venue.id


def test_bulk_delete_tournaments_removes_selected_tournaments(client, session):
    admin_role = session.query(Role).filter_by(name='admin').one()
    admin = User(
        email='bulk-delete-admin@example.com',
        name='Bulk Delete Admin',
        role=admin_role,
        is_admin=True,
    )
    admin.set_password('secret')
    first = Tournament(name='Bulk Delete Event One', format='Modern')
    second = Tournament(name='Bulk Delete Event Two', format='Legacy')
    session.add_all([admin, first, second])
    session.commit()
    first_id = first.id
    second_id = second.id

    with client:
        assert client.post('/login', data={'email': admin.email, 'password': 'secret'}).status_code == 302
        response = client.post(
            '/admin/tournaments/bulk',
            data={
                'bulk_action': 'delete',
                'tournament_ids': [str(first_id), str(second_id)],
            },
        )

    assert response.status_code == 302
    assert response.location == '/'
    session.expire_all()
    assert session.get(Tournament, first_id) is None
    assert session.get(Tournament, second_id) is None
    assert session.query(TournamentLog).filter_by(tournament_id=first_id, action='bulk_delete').one()
    assert session.query(SiteLog).filter_by(action='bulk_delete_tournament').count() == 2


def test_bulk_delete_keeps_deletion_when_audit_logging_fails(client, session, monkeypatch):
    admin_role = session.query(Role).filter_by(name='admin').one()
    admin = User(
        email='bulk-delete-log-failure-admin@example.com',
        name='Bulk Delete Log Failure Admin',
        role=admin_role,
        is_admin=True,
    )
    admin.set_password('secret')
    tournament = Tournament(name='Audit Failure Delete Event', format='Modern')
    session.add_all([admin, tournament])
    session.commit()
    tournament_id = tournament.id

    original_add = db.session.add

    def fail_on_audit_log(instance):
        if isinstance(instance, (SiteLog, TournamentLog)):
            raise RuntimeError('simulated audit log failure')
        return original_add(instance)

    with client:
        assert client.post('/login', data={'email': admin.email, 'password': 'secret'}).status_code == 302
        monkeypatch.setattr(db.session, 'add', fail_on_audit_log)
        response = client.post(
            '/admin/tournaments/bulk',
            data={
                'bulk_action': 'delete',
                'tournament_ids': [str(tournament_id)],
            },
        )

    assert response.status_code == 302
    assert response.location == '/'
    session.expire_all()
    assert session.get(Tournament, tournament_id) is None


def test_venue_bulk_add_rejects_empty_tournament_selection(client, session):
    admin_role = session.query(Role).filter_by(name='admin').one()
    admin = User(
        email='bulk-invalid-venue-admin@example.com',
        name='Bulk Invalid Admin',
        role=admin_role,
        is_admin=True,
    )
    admin.set_password('secret')
    tournament = Tournament(name='Invalid Venue Event', format='Modern')
    venue = Venue(name='Existing Venue')
    session.add_all([admin, tournament, venue])
    session.commit()

    with client:
        assert client.post('/login', data={'email': admin.email, 'password': 'secret'}).status_code == 302
        response = client.post(
            f'/admin/venues/{venue.id}/tournaments/bulk-add',
            data={
                'tournament_ids': [],
            },
        )

    assert response.status_code == 302
    assert response.location == f'/admin/venues/{venue.id}'
    session.expire_all()
    assert session.get(Tournament, tournament.id).venue_id is None


def test_tournament_name_uses_format_timestamp_and_venue(client, session):
    from app.models import Venue, User, Role, Tournament

    admin_role = session.query(Role).filter_by(name='admin').one()
    admin = User(email='admin-tournament-name@example.com', name='Tournament Admin', role=admin_role, is_admin=True)
    admin.set_password('secret')
    venue = Venue(name='Convention Center')
    session.add_all([admin, venue])
    session.commit()

    with client:
        assert client.post('/login', data={'email': admin.email, 'password': 'secret'}).status_code == 302
        response = client.post(
            '/admin/tournaments/new',
            data={
                'name': 'Store Championship',
                'format': 'Modern',
                'structure': 'swiss',
                'cut': 'top8',
                'commander_points': '3,2,1,0,1',
                'round_length': '50',
                'start_table_number': '1',
                'start_time': '2026-06-02T19:30',
                'venue_id': str(venue.id),
            },
        )

    assert response.status_code == 302
    tournament = session.query(Tournament).filter_by(format='Modern').one()
    assert tournament.name == 'Modern - 20260602 - 1930 - Store Championship'
    assert tournament.venue_id == venue.id


def test_tournament_edit_without_venue_defaults_to_table_one(client, session, app):
    app.config['LAST_TABLE_NUMBER'] = 20
    admin_role = session.query(Role).filter_by(name='admin').one()
    user_role = session.query(Role).filter_by(name='user').one()
    admin = User(email='admin-table-fill@example.com', name='Table Admin', role=admin_role, is_admin=True)
    admin.set_password('secret')
    blocker_one = Tournament(name='Blocker One', format='Modern', start_table_number=1)
    blocker_two = Tournament(name='Blocker Two', format='Modern', start_table_number=4)
    target = Tournament(name='Target Tables', format='Modern', start_table_number=10)
    session.add_all([admin, blocker_one, blocker_two, target])
    session.commit()
    for tournament in (blocker_one, blocker_two, target):
        for i in range(4):
            user = User(email=f'table-{tournament.id}-{i}@example.com', name=f'Table {tournament.id} {i}', role=user_role)
            session.add(user)
            session.flush()
            session.add(TournamentPlayer(tournament_id=tournament.id, user_id=user.id))
    session.commit()

    with client:
        assert client.post('/login', data={'email': admin.email, 'password': 'secret'}).status_code == 302
        response = client.post(
            f'/admin/tournaments/{target.id}/edit',
            data={
                'name': 'Target Tables',
                'format': 'Modern',
                'structure': 'swiss',
                'cut': 'none',
                'round_length': '50',
                'start_table_number': '',
            },
        )

    assert response.status_code == 302
    session.refresh(target)
    assert target.start_table_number == 1


def test_tournament_creation_allocates_only_active_tables_at_same_venue(client, session, app):
    app.config['LAST_TABLE_NUMBER'] = 20
    admin_role = session.query(Role).filter_by(name='admin').one()
    admin = User(email='admin-venue-tables@example.com', name='Venue Table Admin', role=admin_role, is_admin=True)
    admin.set_password('secret')
    venue = Venue(name='Table Hall')
    other_venue = Venue(name='Other Hall')
    active = Tournament(name='Active Event', format='Modern', venue=venue, player_cap=4, start_table_number=1)
    completed = Tournament(
        name='Completed Event', format='Modern', venue=venue, player_cap=4,
        start_table_number=3, manually_completed=True,
    )
    elsewhere = Tournament(name='Other Event', format='Modern', venue=other_venue, player_cap=10, start_table_number=1)
    session.add_all([admin, venue, other_venue, active, completed, elsewhere])
    session.commit()

    base_form = {
        'format': 'Modern',
        'structure': 'swiss',
        'cut': 'none',
        'round_length': '50',
        'player_cap': '4',
        'start_table_number': '19',
    }
    with client:
        assert client.post('/login', data={'email': admin.email, 'password': 'secret'}).status_code == 302
        venue_response = client.post(
            '/admin/tournaments/new',
            data={**base_form, 'name': 'Allocated Event', 'venue_id': str(venue.id)},
        )
        standalone_response = client.post(
            '/admin/tournaments/new',
            data={**base_form, 'name': 'Standalone Event'},
        )

    assert venue_response.status_code == 302
    assert standalone_response.status_code == 302
    allocated = session.query(Tournament).filter(Tournament.name.endswith(' - Allocated Event')).one()
    standalone = session.query(Tournament).filter(Tournament.name.endswith(' - Standalone Event')).one()
    assert allocated.start_table_number == 3
    assert standalone.start_table_number == 1


def test_duplicate_booth_numbers_are_blocked_across_artists_and_vendors(client, session):
    from app.models import ArtistProfile, Vendor

    admin_role = session.query(Role).filter_by(name='admin').one()
    admin = User(email='admin-booth@example.com', name='Booth Admin', role=admin_role, is_admin=True)
    admin.set_password('secret')
    venue = Venue(name='Booth Venue')
    vendor = Vendor(name='Existing Vendor', venue=venue, booth_number='12')
    session.add_all([admin, venue, vendor])
    session.commit()

    with client:
        assert client.post('/login', data={'email': admin.email, 'password': 'secret'}).status_code == 302
        response = client.post(
            '/admin/venues/artists',
            data={
                'name': 'Duplicate Artist',
                'venue_id': str(venue.id),
                'booth_number': '12',
            },
            follow_redirects=True,
        )

    assert response.status_code == 200
    assert b'already assigned to vendor Existing Vendor' in response.data
    assert session.query(ArtistProfile).filter_by(name='Duplicate Artist').first() is None


def test_tournament_join_link_uses_local_qr_image(client, session):
    tournament = Tournament(name='Local QR Event', format='Constructed')
    session.add(tournament)
    session.commit()

    response = client.get(f'/t/{tournament.id}/join-link')

    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert f'src="/t/{tournament.id}/join-qr.png"' in html
    assert 'api.qrserver.com' not in html


def test_tournament_join_qr_returns_png(client, session):
    tournament = Tournament(name='PNG QR Event', format='Constructed')
    session.add(tournament)
    session.commit()

    response = client.get(f'/t/{tournament.id}/join-qr.png')

    assert response.status_code == 200
    assert response.mimetype == 'image/png'
    assert response.data.startswith(b'\x89PNG\r\n\x1a\n')
    assert len(response.data) > 100


def test_player_join_qr_only_visible_to_tournament_managers(client, session):
    manager_role = session.query(Role).filter_by(name='manager').one()
    user_role = session.query(Role).filter_by(name='user').one()
    manager = User(email='qr-manager@example.com', name='QR Manager', role=manager_role)
    manager.set_password('secret')
    player = User(email='qr-player@example.com', name='QR Player', role=user_role)
    player.set_password('secret')
    tournament = Tournament(name='QR Visibility Event', format='Constructed')
    session.add_all([manager, player, tournament])
    session.commit()

    with client:
        assert client.post('/login', data={'email': player.email, 'password': 'secret'}).status_code == 302
        response = client.get(f'/t/{tournament.id}')
        assert response.status_code == 200
        html = response.get_data(as_text=True)
        assert 'Player Join QR' not in html
        assert 'placeholder="Passcode"' in html

        client.get('/logout')
        assert client.post('/login', data={'email': manager.email, 'password': 'secret'}).status_code == 302
        response = client.get(f'/t/{tournament.id}')
        assert response.status_code == 200
        html = response.get_data(as_text=True)
        assert 'Player Join QR' in html


def test_tournament_information_and_management_actions_are_in_separate_box(client, session):
    manager_role = session.query(Role).filter_by(name='manager').one()
    manager = User(email='information-manager@example.com', name='Information Manager', role=manager_role)
    manager.set_password('secret')
    tournament = Tournament(name='Information Panel Event', format='Constructed', cut='top8')
    session.add_all([manager, tournament])
    session.commit()

    with client:
        assert client.post('/login', data={'email': manager.email, 'password': 'secret'}).status_code == 302
        response = client.get(f'/t/{tournament.id}')

    assert response.status_code == 200
    html = response.get_data(as_text=True)
    tournament_controls = re.search(
        r'<section[^>]+aria-label="Tournament actions".*?</section>', html, re.DOTALL
    ).group()
    information_controls = re.search(
        r'<section[^>]+aria-label="Information and management actions".*?</section>', html, re.DOTALL
    ).group()

    assert html.index('Tournament Controls') < html.index('Information and Management')
    assert '<h3>Information and Management</h3>' in information_controls
    assert '<p>' not in information_controls
    for label in ('Print', 'Standings', 'Bracket', 'Player Deck Lists', 'Logs', 'Manage Players'):
        assert label in information_controls
        assert label not in tournament_controls
    for label in ('Pair Next Round', 'Set Rounds'):
        assert label in tournament_controls
        assert label not in information_controls


def test_home_active_count_matches_active_tournament_page_for_legacy_completed_tournaments(session, client):
    role_admin = session.query(Role).filter_by(name='admin').first()
    role_user = session.query(Role).filter_by(name='user').first()
    admin = User(email='legacy-admin@example.com', name='Legacy Admin', role=role_admin, is_admin=True)
    admin.set_password('secret')
    tournament = Tournament(name='Legacy Completed Event', format='Constructed', rounds_override=1)
    session.add_all([admin, tournament])
    session.commit()

    player_one = User(email='legacy-player-one@example.com', name='Legacy Player One', role=role_user)
    player_two = User(email='legacy-player-two@example.com', name='Legacy Player Two', role=role_user)
    session.add_all([player_one, player_two])
    session.commit()

    tournament_player_one = TournamentPlayer(tournament_id=tournament.id, user_id=player_one.id)
    tournament_player_two = TournamentPlayer(tournament_id=tournament.id, user_id=player_two.id)
    session.add_all([tournament_player_one, tournament_player_two])
    session.commit()

    result = MatchResult(player1_wins=2, player2_wins=0)
    round_one = Round(tournament_id=tournament.id, number=1)
    session.add_all([result, round_one])
    session.commit()
    session.add(Match(
        round_id=round_one.id,
        player1_id=tournament_player_one.id,
        player2_id=tournament_player_two.id,
        table_number=1,
        completed=True,
        result_id=result.id,
    ))
    session.commit()

    assert tournament.ended_at is None
    assert client.post('/login', data={'email': admin.email, 'password': 'secret'}).status_code == 302

    home_response = client.get('/home')
    active_response = client.get('/')

    assert home_response.status_code == 200
    assert active_response.status_code == 200
    assert b'<span>Active tournaments</span><strong>0</strong>' in home_response.data
    assert b'Legacy Completed Event' not in active_response.data


def test_staff_page_hides_completed_tournaments(session, client):
    role_admin = session.query(Role).filter_by(name='admin').one()
    admin = User(email='staff-page-admin@example.com', name='Staff Admin', role=role_admin, is_admin=True)
    admin.set_password('secret')
    active = Tournament(name='Active Staff Event', format='Constructed')
    complete = Tournament(name='Completed Staff Event', format='Draft', manually_completed=True)
    session.add_all([admin, active, complete])
    session.commit()

    assert client.post('/login', data={'email': admin.email, 'password': 'secret'}).status_code == 302
    response = client.get('/admin/staff')

    assert response.status_code == 200
    assert b'Active Staff Event' in response.data
    assert b'Completed Staff Event' not in response.data
