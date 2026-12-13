"""End-to-end checks for organizer-created accounts and event lists."""
import csv
import io
import json
import re
from datetime import timedelta
from urllib.parse import parse_qs

import pytest

from app.models import (
    League, LeaguePlayer, PasswordResetToken, PasswordSetup, RegistrationInvite,
    Role, Tournament, TournamentPlayer, User, Venue, utc_now,
)


@pytest.fixture
def organizer(session, client):
    user = User(name='Organizer', email='organizer@example.com', role=session.query(Role).filter_by(name='admin').one())
    user.set_password('organizing')
    session.add(user)
    session.commit()
    assert client.post('/login', data={'email': user.email, 'password': 'organizing'}).status_code == 302
    return user


@pytest.fixture
def outbox(app, monkeypatch):
    messages = []
    app.config.update(MAILGUN_API_KEY='test', MAILGUN_DOMAIN='mg.example.com')

    class Sent:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def send(request, timeout):
        messages.append({k: v[0] for k, v in parse_qs(request.data.decode()).items()})
        return Sent()

    monkeypatch.setattr('app.app.urllib.request.urlopen', send)
    return messages


@pytest.fixture
def player(organizer, client, session, outbox):
    response = client.post('/admin/bulk-register', data={
        'first_name': 'María', 'last_name': 'De León', 'email': 'player@example.com',
    })
    assert response.status_code == 302 and not outbox
    assert session.query(TournamentPlayer).count() == 0
    user = session.query(User).filter_by(email='player@example.com').one()
    assert user.name == 'María De León' and user.password_setup and not user.password_hash
    client.get('/logout')
    return user


def code_from(message):
    return re.search(r'\b[0-9]{6}\b', message['text']).group()


def submit_code(client, code, password='new password', confirm='new password'):
    return client.post('/password-reset/code', data={
        'code': code, 'password': password, 'password_confirm': confirm,
    })


def test_first_login_requires_code_then_regular_login_and_reset(player, client, session, outbox):
    response = client.post('/login', data={'email': player.email, 'password': 'anything'}, follow_redirects=True)
    assert response.request.path == '/password-reset/code' and b'Authentication code' in response.data
    assert len(outbox) == 1 and outbox[0]['to'] == player.email
    code = code_from(outbox[0])
    assert code.encode() not in response.data
    assert player.password_setup.code_hash != code
    with client.session_transaction() as state:
        assert '_user_id' not in state and code not in str(state)
    assert b'same password' in submit_code(client, code, confirm='different').data
    assert b'same password' in submit_code(client, code, '', '').data
    assert not player.password_hash
    result = submit_code(client, code)
    assert result.status_code == 302 and result.location.endswith('/login')
    assert player.check_password('new password') and player.public_key
    assert not player.password_setup and session.query(PasswordSetup).count() == 0
    assert submit_code(client, code, 'again', 'again').status_code == 302
    assert player.check_password('new password')
    assert client.post('/login', data={'email': player.email, 'password': 'new password'}).status_code == 302
    with client.session_transaction() as state:
        assert state['_user_id'] == str(player.id)
    client.get('/logout')
    client.post('/password-reset', data={'email': player.email})
    assert '/password-reset/' in outbox[-1]['text'] and session.query(PasswordResetToken).count() == 1


def test_first_login_resend_expiry_and_attempt_limit(player, client, session, outbox, monkeypatch):
    codes = iter([1234, 654321, 765432])
    monkeypatch.setattr('app.app.secrets.randbelow', lambda n: next(codes))
    result = client.post('/password-reset', data={'email': player.email})
    assert result.location.endswith('/password-reset/code')
    assert not session.query(PasswordResetToken).count()
    assert code_from(outbox[0]) == '001234'
    client.post('/password-reset/code', data={'action': 'resend'})
    assert len(outbox) == 1
    for _ in range(5):
        assert b'Incorrect code' in submit_code(client, '999999').data
    assert b'unavailable' in submit_code(client, '001234').data
    player.password_setup.sent_at = utc_now() - timedelta(minutes=2)
    session.commit()
    client.post('/password-reset/code', data={'action': 'resend'})
    assert code_from(outbox[-1]) == '654321'
    assert b'Incorrect code' in submit_code(client, '001234').data
    player.password_setup.sent_at = utc_now() - timedelta(days=1)
    session.commit()
    assert b'expired' in submit_code(client, '654321').data
    assert not player.password_hash
    client.post('/login', data={'email': player.email})
    assert code_from(outbox[-1]) == '765432'
    assert submit_code(client, '765432').status_code == 302 and player.check_password('new password')


def test_pending_account_does_not_skip_setup_if_password_assigned_or_locked(player, client, session, outbox):
    player.set_password('temporary')
    session.commit()
    result = client.post('/login', data={'email': player.email, 'password': 'temporary'})
    assert result.location.endswith('/password-reset/code')
    player.locked_at = utc_now()
    session.commit()
    assert b'unavailable' in submit_code(client, code_from(outbox[0])).data
    assert player.password_setup and player.locked_at
    with client.session_transaction() as state:
        assert '_user_id' not in state


def test_first_login_mail_failure_can_be_retried(app, client, player, outbox):
    app.config['MAILGUN_API_KEY'] = ''
    response = client.post('/login', data={'email': player.email}, follow_redirects=True)
    assert b'could not send' in response.data
    assert not player.password_setup.code_hash and not player.password_setup.sent_at
    app.config['MAILGUN_API_KEY'] = 'test'
    assert client.post('/login', data={'email': player.email}).location.endswith('/password-reset/code')
    assert len(outbox) == 1


def test_bulk_invalid_rows_and_capacity_are_atomic(organizer, session, client):
    event = Tournament(name='Event', format='Draft', player_cap=1)
    session.add(event)
    session.commit()
    data = {'first_name': ['First', 'Second'], 'last_name': ['One', 'Two'], 'tournament_id': event.id}
    for second, message in [
        ('not-an-email', b'valid email'), ('FIRST@example.com', b'repeats'),
        (organizer.email, b'already registered'), ('another@example.com', b'entire batch'),
    ]:
        data['email'] = ['first@example.com', second]
        page = client.post('/admin/bulk-register', data=data)
        assert message in page.data and b'value="First"' in page.data and b'value="Second"' in page.data
    data['email'] = ['first@example.com']
    assert b'Each row' in client.post('/admin/bulk-register', data=data).data
    event.manually_completed = True
    session.commit()
    data['email'] = ['first@example.com', 'second@example.com']
    assert b'active tournament' in client.post('/admin/bulk-register', data=data).data
    assert client.post('/admin/bulk-register', data={'names': 'Legacy', 'existing_user_ids': organizer.id}).status_code == 200
    assert session.query(User).count() == 1 and session.query(TournamentPlayer).count() == 0


def test_invite_referrer_distinct_from_admin_and_backup(organizer, client, session, outbox):
    payload = {'email': 'invite@example.com', 'invited_by': '  Taylor Chen  '}
    page = client.post('/admin/registration-invites', data=payload, follow_redirects=True)
    assert b'name="invited_by"' in page.data and b'Taylor Chen' in page.data
    invite = session.query(RegistrationInvite).one()
    assert invite.invited_by == 'Taylor Chen' and invite.created_by == organizer
    assert outbox[0]['to'] == payload['email']
    client.post('/admin/registration-invites', data={'email': 'another@example.com'})
    assert session.query(RegistrationInvite).filter_by(email='another@example.com').one().invited_by is None
    pending = User(email='first@example.com', name='First Player',
                   password_setup=PasswordSetup(code_hash='never-export-this', sent_at=utc_now(), failed_attempts=2))
    session.add(pending)
    session.commit()
    data = client.get('/admin/backup/export').data
    assert b'never-export-this' not in data
    assert any(row['needs_password_setup'] for row in json.loads(data)['users'])
    invite.invited_by = None
    session.commit()
    client.post('/admin/backup', data={'backup_file': (io.BytesIO(data), 'backup.json'), 'overwrite': 'yes'})
    assert invite.invited_by == 'Taylor Chen' and invite.created_by == organizer
    assert pending.password_setup and not pending.password_setup.code_hash
    assert not pending.password_setup.sent_at and not pending.password_setup.failed_attempts


def test_completed_leagues_are_collapsed_on_both_lists(organizer, session, client):
    active = League(name='Winter season')
    done = League(name='Summer season', completed_at=utc_now(), is_cube_league=True)
    session.add_all([LeaguePlayer(league=league, user=organizer) for league in (active, done)])
    session.commit()
    for path in ('/admin/leagues', '/my-leagues'):
        html = client.get(path).get_data(as_text=True)
        visible, archived = html.split('<details class="panel-card completed-leagues">')
        assert active.name in visible and done.name not in visible
        assert done.name in archived.split('</details>')[0] and active.name not in archived
        assert 'Completed Leagues (1)' in archived
    client.post(f'/admin/leagues/{done.id}', data={'action': 'reopen'})
    assert done.name.encode() in client.get('/admin/leagues').data
    assert b'completed-leagues' not in client.get('/my-leagues').data


def test_schedule_and_csv_separate_venues_and_exclude_old_or_finished(organizer, session, client):
    north, south = Venue(name='North Hall'), Venue(name='South Hall')
    now = utc_now()
    for title, venue, offset, options in [
        ('Later event', north, 2, {}), ('In progress', north, -1, {}),
        ('At South', south, 3, {}), ('No location', None, 5, {}),
        ('Finished early', north, 1, {'ended_at': now}), ('Marked complete', south, 1, {'manually_completed': True}),
        ('Old event', north, -48, {}), ('Not scheduled', south, None, {}),
    ]:
        session.add(Tournament(name=title, format='Draft', venue=venue,
                               start_time=now + timedelta(hours=offset) if offset is not None else None, **options))
    session.commit()
    path = '/admin/schedule'
    html = client.get(path).get_data(as_text=True)
    assert html.count('class="panel-card venue-schedule"') == 3
    assert html.index('In progress') < html.index('Later event') < html.index('At South')
    csv_data = client.get(path + '/export.csv').get_data(as_text=True)
    for name in ('Old event', 'Finished early', 'Marked complete', 'Not scheduled'):
        assert name not in html and name not in csv_data
    assert 'No location' in html and 'No venue assigned,No location' in csv_data
    filtered = client.get(path, query_string={'venue_id': north.id}).data
    assert b'In progress' in filtered and b'At South' not in filtered and b'No location' not in filtered
    exported = client.get(path + '/export.csv', query_string={'venue_id': north.id})
    rows = list(csv.DictReader(io.StringIO(exported.get_data(as_text=True))))
    assert [(r['Venue'], r['Tournament']) for r in rows] == [('North Hall', 'In progress'), ('North Hall', 'Later event')]
    assert client.get(path + '?venue_id=unassigned').data.count(b'No location') == 1
    assert client.get(path + '/export.csv?venue_id=invalid').status_code == 404


def test_setup_code_bound_to_email_and_consumed_across_browsers(player, client, session, outbox, app):
    client.post('/login', data={'email': player.email})
    first_code = code_from(outbox[0])
    player.email = 'changed@example.com'
    player.password_setup.sent_at = utc_now() - timedelta(minutes=2)
    session.commit()
    assert b'unavailable' in submit_code(client, first_code).data
    assert not player.password_hash
    second_client = app.test_client()
    second_client.post('/login', data={'email': player.email})
    client.post('/login', data={'email': player.email})
    assert len(outbox) == 2 and outbox[-1]['to'] == player.email
    current_code = code_from(outbox[-1])
    assert submit_code(second_client, current_code).location.endswith('/login')
    assert b'unavailable' in submit_code(client, current_code, 'other', 'other').data
    assert player.check_password('new password')


def test_player_cannot_use_organizer_pages(client, session):
    user = User(name='Player', email='test@example.com', role=session.query(Role).filter_by(name='user').one())
    user.set_password('sample')
    session.add(user)
    session.commit()
    client.post('/login', data={'email': user.email, 'password': 'sample'})
    for page in ('bulk-register', 'registration-invites', 'schedule', 'schedule/export.csv', 'leagues'):
        assert client.get('/admin/' + page).status_code == 403
    data = {'first_name': 'First', 'last_name': 'Last', 'email': 'another@example.com'}
    assert client.post('/admin/bulk-register', data=data).status_code == 403
    assert client.post('/admin/registration-invites', data=data).status_code == 403
    assert session.query(User).count() == 1 and not session.query(RegistrationInvite).count()
