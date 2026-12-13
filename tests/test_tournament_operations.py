import io
import json
import re
from datetime import date

import pytest

from app.models import (
    ApiKey, ArtistProfile, BlacklistedFingerprint, BlacklistedIP, League, LeagueCube,
    LeagueCubeVote, LeaguePlayDate, LeaguePlayDateCube, LeaguePlayer,
    LostFoundItem, Match, MatchResult, PermissionGrant, Role, Round, ScopeAssignment,
    ScopedRoleAssignment, Tournament, TournamentPlayer, User, Vendor, Venue,
)
from app.pairing import compute_standings, draft_seating_tables, pair_round, swiss_rounds


def account(session, name, role='user'):
    user = User(name=name, email=f'{name}@example.com', role=session.query(Role).filter_by(name=role).one())
    user.set_password('secret')
    session.add(user)
    session.flush()
    return user


def login(client, user):
    client.get('/logout')
    response = client.post('/login', data={'email': user.email, 'password': 'secret'})
    assert response.status_code == 302


@pytest.fixture
def admin(client, session):
    user = account(session, 'Organizer', 'admin')
    session.commit()
    login(client, user)
    return user


def event(session, count, **options):
    t = Tournament(name='Invitational', format=options.pop('format', 'Draft'), **options)
    session.add(t)
    session.flush()
    role = session.query(Role).filter_by(name='user').one()
    players = [TournamentPlayer(tournament=t, user=User(name=f'Player {i}', role=role))
               for i in range(count)]
    session.add_all(players)
    session.commit()
    return t, players


def play(session, tournament, number):
    rnd = Round(tournament=tournament, number=number)
    session.add(rnd)
    session.flush()
    return sorted(pair_round(tournament, rnd, session), key=lambda m: m.table_number)


def finish(session, matches):
    for m in matches:
        if m.player2_id:
            m.completed = True
            m.result = MatchResult(player1_wins=2, player2_wins=0)
    session.commit()


def test_cube_form_reserves_first_table_and_rejects_overlap(admin, client, session):
    owner = account(session, 'Owner')
    venue = Venue(name='Store')
    session.add(venue)
    session.commit()
    page = client.get('/admin/tournaments/new')
    assert b'cube_owner_bye_exempt' in page.data
    form = dict(name='Championship', format='Draft', is_cube='1', cube_owner_id=owner.id,
                cube_owner_bye_exempt='1', venue_id=venue.id)
    assert client.post('/admin/tournaments/new', data=form).status_code == 302
    t = session.query(Tournament).one()
    assert (t.cube_owner, t.cube_owner_bye_exempt, t.start_table_number) == (owner, True, 1)
    assert b'overlaps' in client.post('/admin/tournaments/new', data=form).data
    assert b'cube_owner_id' in client.get(f'/admin/tournaments/{t.id}/edit').data
    del form['cube_owner_bye_exempt']
    form['start_table_number'] = '7'
    assert client.post(f'/admin/tournaments/{t.id}/edit', data=form).status_code == 302
    assert not t.cube_owner_bye_exempt and t.start_table_number == 1


@pytest.mark.parametrize('pairing', ['swiss', 'round_robin'])
def test_cube_owner_plays_at_one_in_odd_multiple_pods(session, pairing):
    t, players = event(session, 15, is_cube=True, pairing_type=pairing, cube_owner_bye_exempt=True)
    owner = players[-1]
    t.cube_owner = owner.user
    t.pairing_options = json.dumps({'draft_seating': [[p.id for p in players[:8]], [p.id for p in players[8:]]]})
    session.commit()
    assert draft_seating_tables(t, session)[0][0] == owner
    seen = set()
    for number in range(1, 4):
        matches = play(session, t, number)
        assert matches[0].table_number == 1
        assert owner in (matches[0].player1, matches[0].player2) and matches[0].player2
        assert len(matches) == 8
        for match in matches:
            if match.player2:
                pair = frozenset((match.player1_id, match.player2_id))
                assert pair not in seen
                seen.add(pair)
        finish(session, matches)


def test_owner_bye_only_when_all_other_choices_force_rematch(session):
    t, players = event(session, 3, is_cube=True, cube_owner_bye_exempt=True)
    owner, first, second = players
    t.cube_owner = owner.user
    session.commit()
    finish(session, play(session, t, 1))
    matches = play(session, t, 2)
    assert owner in (matches[0].player1, matches[0].player2) and matches[0].player2
    finish(session, matches)
    final = play(session, t, 3)
    assert final[0].player1 == owner and final[0].player2 is None and final[0].completed
    assert {final[1].player1, final[1].player2} == {first, second}


def test_granted_byes_are_opening_wins_and_do_not_affect_draft_roster(admin, client, session):
    t, players = event(session, 7)
    first, second = players[:2]
    url = f'/t/{t.id}/players'
    assert b'Grant bye' in client.get(url).data
    for p, count in [(first, 2), (second, 1)]:
        assert client.post(f'{url}/{p.id}/byes', data={'granted_byes': count}).status_code == 302
    assert swiss_rounds(players) == 4
    assert client.post(f'/t/{t.id}/pair-next-round').status_code == 302
    rnd = session.query(Round).one()
    assert sum(map(len, json.loads(t.pairing_options)['draft_seating'])) == 7
    byes = [m for m in rnd.matches if m.player2_id is None]
    assert len(byes) == 3 and {first, second}.issubset({m.player1 for m in byes})
    assert all(m.completed and (m.result.player1_wins, m.result.player2_wins) == (2, 0) for m in byes)
    client.post(f'{url}/{first.id}/byes', data={'granted_byes': 0})
    client.post(f'{url}/{players[-1].id}/byes', data={'granted_byes': 2})
    assert first.granted_byes == 2 and players[-1].granted_byes == 0
    finish(session, rnd.matches)
    round_two = play(session, t, 2)
    assert [m.player1 for m in round_two if not m.player2] == [first]
    row = next(row for row in compute_standings(t, session) if row['tp'] == first)
    assert (row['points'], row['gw'], row['omw'], row['ogw']) == (6, 1, .33, .33)


def test_bye_grants_validate_scope_count_and_format(admin, client, session):
    t, players = event(session, 4)
    p = players[0]
    url = f'/t/{t.id}/players/{p.id}/byes'
    for invalid in [-1, 4, 'two']:
        client.post(url, data={'granted_byes': invalid})
        assert p.granted_byes == 0
    other, _ = event(session, 2)
    assert client.post(f'/t/{other.id}/players/{p.id}/byes', data={'granted_byes': 1}).status_code == 404
    for fmt, structure, pairing in [('Draft', 'single_elim', 'swiss'), ('Commander', 'swiss', 'swiss'),
                                    ('Draft', 'swiss', 'round_robin')]:
        t.format, t.structure, t.pairing_type = fmt, structure, pairing
        session.commit()
        client.post(url, data={'granted_byes': 1})
        assert p.granted_byes == 0
    judge = account(session, 'Judge', 'event head judge')
    t.format, t.pairing_type = 'Draft', 'swiss'
    session.commit()
    login(client, judge)
    assert client.post(url, data={'granted_byes': 1}).status_code == 403
    t.head_judge = judge
    session.commit()
    assert client.post(url, data={'granted_byes': 1}).status_code == 302
    assert p.granted_byes == 1


def test_private_seating_codes_are_scoped_consumed_and_revocable(admin, client, session):
    t, players = event(session, 10, is_cube=True)
    _, foreign = event(session, 2)
    a, b = players[0], players[-1]
    a.user = account(session, 'PlayerA')
    b.user = account(session, 'PlayerB')
    t.cube_owner = a.user
    session.commit()
    path = f'/t/{t.id}'

    def enable(p):
        return f'/t/{p.tournament_id}/players/{p.id}/linked-seating'

    for p in (a, b, foreign[0]):
        assert client.post(enable(p), data={'enabled': 1}).status_code == 302
        assert re.fullmatch('[0-9]{6}', p.seating_code)
    assert a.seating_code != b.seating_code
    # Use a foreign code known not to collide with either local player's code.
    foreign[0].seating_code = next(code for code in ('000001', '000002', '000003')
                                   if code not in (a.seating_code, b.seating_code))
    session.commit()
    assert a.seating_code.encode() not in client.get(path + '/players').data
    own_code, peer_code = a.seating_code, b.seating_code
    login(client, a.user)
    assert client.post(enable(a), data={'enabled': 0}).status_code == 403
    assert client.post(path + f'/players/{a.id}/byes', data={'granted_byes': 1}).status_code == 403
    for url in (path, path + '/players'):
        html = client.get(url).data
        assert own_code.encode() in html and peer_code.encode() not in html
    for code in (own_code, foreign[0].seating_code, '12345x'):
        client.post(path + '/linked-seating', data={'code': code})
        assert a.linked_player_id is None
    assert client.post(path + '/linked-seating', data={'code': peer_code}).status_code == 302
    assert a.seating_code is b.seating_code is None
    assert (a.linked_player_id, b.linked_player_id) == (b.id, a.id)
    assert client.post(path + '/linked-seating', data={'code': peer_code}).status_code == 403
    pods = draft_seating_tables(t, session, rebalance=True)
    assert pods[0][:2] == [a, b]
    tables = {p: m.table_number for m in play(session, t, 1) for p in (m.player1, m.player2)}
    assert tables[a] == 1 and tables[b] == 2
    login(client, admin)
    client.post(enable(b), data={'enabled': 0})
    assert not b.seating_code and not b.linked_player_id and not a.linked_player_id
    assert a.seating_code


def test_seating_disabled_by_default_and_reset_on_replacement(admin, client, session):
    t, players = event(session, 2)
    a, b = players
    a.user = account(session, 'First')
    alternate = account(session, 'Alternate')
    session.commit()
    login(client, a.user)
    assert client.post(f'/t/{t.id}/linked-seating', data={'code': '123456'}).status_code == 403
    login(client, admin)
    a.linked_player_id, b.linked_player_id = b.id, a.id
    a.granted_byes = 1
    session.commit()
    client.post(f'/t/{t.id}/players/{a.id}/replace', data={'replacement_user_id': alternate.id})
    assert a.user == alternate and a.granted_byes == 0
    assert not a.linked_player_id and not a.seating_code and b.seating_code


def test_new_fields_round_trip_without_exporting_codes(admin, client, session):
    t, players = event(session, 3, is_cube=True, cube_owner=admin, cube_owner_bye_exempt=True)
    a, b, c = players
    a.linked_player_id, b.linked_player_id = b.id, a.id
    a.granted_byes, c.seating_code = 1, '012345'
    t.pairing_options = json.dumps({'draft_seating': [[a.id, b.id, c.id]]})
    session.commit()
    data = client.get('/admin/backup/export').data
    assert b'seating_code' not in data
    session.delete(t)
    session.commit()
    result = client.post('/admin/backup', data={'backup_file': (io.BytesIO(data), 'backup.json'), 'overwrite': 'yes'})
    assert result.status_code in (200, 302)
    restored = session.query(Tournament).one()
    assert restored.cube_owner == admin and restored.cube_owner_bye_exempt
    a, b, c = sorted(restored.players, key=lambda p: p.user.name)
    assert (a.granted_byes, a.linked_player_id, b.linked_player_id) == (1, b.id, a.id)
    assert re.fullmatch('[0-9]{6}', c.seating_code)
    assert json.loads(restored.pairing_options)['draft_seating'] == [[a.id, b.id, c.id]]


def test_blacklist_search_and_independent_actions(admin, client, session):
    ip = BlacklistedIP(ip_address='192.0.2.50')
    fp = BlacklistedFingerprint(fingerprint='fingerprint-a', source_ip=ip.ip_address)
    other = BlacklistedIP(ip_address='198.51.100.10')
    session.add_all([ip, fp, other])
    session.commit()
    page = '/admin/security/ip-blacklist'
    html = client.get(page, query_string={'q': '192.0.2'}).data
    assert b'Unblacklist IP' in html and b'Unblacklist fingerprint' in html
    assert ip.ip_address.encode() in html and other.ip_address.encode() not in html
    response = client.post(f'/admin/security/fingerprints/{fp.id}/unblacklist', data={'q': '192.0.2'})
    assert 'q=192.0.2' in response.location and not fp.is_active and ip.is_active
    fp.is_active = True
    session.commit()
    url = f'{page}/{ip.id}/toggle'
    client.post(url, data={'active': '0'})
    assert not ip.is_active and fp.is_active
    client.post(url, data={'active': '0', 'include_fingerprints': '1'})
    assert not ip.is_active and not fp.is_active and other.is_active


def test_remove_venue_preserves_records_and_clears_scoped_access(admin, client, session):
    venue = Venue(name='Store')
    vendor = Vendor(name='Vendor', venues=[venue])
    artist = ArtistProfile(name='Artist', venues=[venue])
    t = Tournament(name='Event', format='Draft', venue=venue)
    session.add_all([venue, t, vendor, artist])
    session.flush()
    item = LostFoundItem(title='Sleeves', venue_id=venue.id)
    session.add_all([item, ScopeAssignment(user=admin, scope_type='venue', scope_id=venue.id),
                     ScopedRoleAssignment(user=admin, role=admin.role, scope_type='venue', scope_id=venue.id),
                     PermissionGrant(user=admin, scope_type='venue', scope_id=venue.id, permission='venues.manage')])
    session.commit()
    assert b'Remove venue' in client.get('/admin/venues').data
    vid = venue.id
    assert client.post(f'/admin/venues/{vid}/delete').status_code == 302
    assert session.get(Venue, vid) is None and t.venue_id is None and item.venue_id is None
    assert not artist.venues and not vendor.venues
    for model in (ScopeAssignment, ScopedRoleAssignment, PermissionGrant):
        assert not session.query(model).filter_by(scope_type='venue', scope_id=vid).first()


def test_league_completion_reversible_with_standings_and_vote_history(admin, client, session):
    league = League(name='Season', is_cube_league=True)
    day = LeaguePlayDate(league=league, play_date=date(2026, 12, 12))
    cube = LeagueCube(league=league, cube_cobra_url='https://cubecobra.com/cube/overview/example', title='Cube')
    vote = LeagueCubeVote(league=league, play_date=day, cube=cube, user=admin, votes=2)
    admin.discord_user_id, admin.discord_username = '1001', 'organizer'
    token = ApiKey.create_token()
    headers = {'X-API-Key': token}
    session.add_all([LeaguePlayer(league=league, user=admin), LeaguePlayDateCube(play_date=day, cube=cube),
                     vote, ApiKey.from_token(token, admin, 'Voting')])
    session.commit()
    path = f'/admin/leagues/{league.id}'
    assert b'Mark league complete' in client.get(path).data
    complete = client.post(path, data={'action': 'complete'}, follow_redirects=True)
    assert b'Reopen league' in complete.data and league.completed_at
    assert b'Season' not in client.get('/admin/tournaments/new').data
    assert b'Season' in client.get('/my-leagues').data
    assert b'League complete' in client.get(f'/leagues/{league.id}/cubes').data
    assert client.get(f'/leagues/{league.id}').status_code == 200
    play_dates = f'/api/v1/leagues/{league.id}/play-dates'
    payload = client.get(play_dates, headers=headers).get_json()
    assert payload['league']['completed_at'] and not payload['play_dates'][0]['is_active']
    attempt = client.post('/api/v1/discord/cube-vote', headers=headers, json={
        'league_id': league.id, 'play_date_id': day.id, 'cube_id': cube.id,
        'discord_user_id': admin.discord_user_id, 'selected': False,
    })
    assert attempt.status_code == 409 and vote.votes == 2
    client.post(path, data={'action': 'update_settings'})
    assert league.is_cube_league
    client.post(path, data={'action': 'reopen'})
    assert league.completed_at is None and b'Season' in client.get('/admin/tournaments/new').data
    assert client.get(play_dates, headers=headers).get_json()['play_dates'][0]['is_active']
    assert vote.votes == 2


def test_user_manager_revokes_only_selected_key(admin, client, session):
    target = account(session, 'ApiUser', 'manager')
    token = ApiKey.create_token()
    key = ApiKey.from_token(token, target, 'Tournament sync')
    other = ApiKey.from_token(ApiKey.create_token(), admin, 'Admin key')
    session.add_all([key, other])
    session.commit()
    headers = {'X-API-Key': token}
    assert client.get('/api/v1/leagues', headers=headers).status_code == 200
    path = f'/admin/users/{target.id}'
    html = client.get(path).data
    assert b'Revoke API key' in html and token.encode() not in html
    assert client.post(f'{path}/api-keys/{other.id}/revoke').status_code == 404
    assert client.post(f'{path}/api-keys/{key.id}/revoke').status_code == 302
    assert key.revoked_at and not other.revoked_at
    assert client.get('/api/v1/leagues', headers=headers).status_code == 401


def test_permissions_deny_administrative_actions(client, session):
    manager = account(session, 'Manager', 'manager')
    manager.permission_overrides = json.dumps({'admin.ip_blacklist': 'allow', 'leagues.complete': 'deny'})
    venue = Venue(name='Store')
    league = League(name='Season')
    ip = BlacklistedIP(ip_address='192.0.2.12')
    session.add_all([venue, league, ip])
    session.flush()
    session.add_all([ScopeAssignment(user=manager, scope_type='venue', scope_id=venue.id),
                     ScopeAssignment(user=manager, scope_type='league', scope_id=league.id)])
    session.commit()
    login(client, manager)
    assert b'Unblacklist IP' not in client.get('/admin/security/ip-blacklist').data
    assert client.post(f'/admin/security/ip-blacklist/{ip.id}/toggle').status_code == 403
    assert client.post('/admin/security/fingerprints/1/unblacklist').status_code == 403
    assert client.post(f'/admin/users/{manager.id}/api-keys/1/revoke').status_code == 403
    assert client.post(f'/admin/venues/{venue.id}/delete').status_code == 403
    assert client.post(f'/admin/leagues/{league.id}', data={'action': 'complete'}).status_code == 403
    assert not league.completed_at and ip.is_active


def test_role_schema_matches_defaults(admin, client, session):
    from pathlib import Path
    from app.models import DEFAULT_ROLE_PERMISSIONS, all_permission_keys

    path = Path(__file__).parents[1] / 'documentation' / 'permissions.schema.json'
    schema = json.loads(path.read_text())
    keys = schema['properties']['permissions']['properties']
    assert set(keys) == set(all_permission_keys())
    for name, values in DEFAULT_ROLE_PERMISSIONS.items():
        assert set(schema['x-default-role-permissions'][name]) == {k for k, v in values.items() if v}
    admin_page = client.get('/admin/permissions')
    assert all(key.encode() in admin_page.data for key in keys)
    assert not session.query(Role).filter_by(name='manager').one().permissions_dict().get('tournaments.manage_linked_seating')


def test_odd_seating_keeps_pairs_in_pods_across_reload(session):
    t, players = event(session, 9, is_cube=True)
    t.cube_owner = players[0].user
    for a, b in zip(players[1::2], players[2::2]):
        a.linked_player_id, b.linked_player_id = b.id, a.id
    session.commit()
    pods = draft_seating_tables(t, session)
    assert pods == draft_seating_tables(t, session)
    assert pods[0][0] == players[0]
    assert sorted(p.id for pod in pods for p in pod) == sorted(p.id for p in players)
    for pod in pods:
        for i, p in enumerate(pod):
            if p.linked_player_id:
                assert any(peer.id == p.linked_player_id and abs(i - j) == 1 for j, peer in enumerate(pod))


def test_cube_cut_and_manual_tables_preserve_opponents(admin, client, session):
    from app.pairing import create_manual_pairings

    t, p = event(session, 4, is_cube=True, cut='top4', rounds_override=1)
    t.cube_owner = p[-1].user
    rnd = Round(tournament=t, number=1)
    session.add(rnd)
    session.flush()
    matches = create_manual_pairings(t, rnd, [[p[0].id, p[1].id], [p[2].id, p[3].id]], session)
    assert matches[1].table_number == 1 and matches[1].player2 == p[-1]
    finish(session, matches)
    client.post(f'/t/{t.id}/pair-next-round')
    top = session.query(Round).filter_by(tournament_id=t.id, number=2).one()
    first = session.query(Match).filter_by(round_id=top.id, table_number=1).one()
    assert p[-1] in (first.player1, first.player2)
    assert len(top.matches) == 2


def test_grant_revocation_and_locked_score(admin, client, session):
    t, p = event(session, 4, format='Modern')
    path = f'/t/{t.id}/players/{p[0].id}/byes'
    for count in (3, 0, 1):
        client.post(path, data={'granted_byes': count})
        assert p[0].granted_byes == count
    matches = play(session, t, 1)
    bye = next(m for m in matches if m.player1 == p[0])
    assert not bye.player2_id and len(matches) == 3
    client.post(f'/match/{bye.id}', data={'p1_wins': 0, 'p2_wins': 1, 'draws': 1})
    assert (bye.result.player1_wins, bye.result.player2_wins, bye.result.draws) == (2, 0, 0)


def test_cube_owner_requires_permission_even_on_direct_post(client, session):
    manager = account(session, 'NoOwner', 'manager')
    manager.permission_overrides = json.dumps({'tournaments.manage_cube_owner': 'deny'})
    session.commit()
    login(client, manager)
    url = '/admin/tournaments/new'
    assert b'cube_owner_id' not in client.get(url).data
    result = client.post(url, data={'name': 'Cube', 'format': 'Draft', 'is_cube': 1,
                                    'cube_owner_id': manager.id})
    assert result.status_code == 403 and session.query(Tournament).count() == 0
