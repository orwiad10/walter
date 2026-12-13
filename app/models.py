from .app import db
from flask_login import UserMixin
from datetime import datetime, timezone
from sqlalchemy import CheckConstraint, UniqueConstraint
import uuid
import os
import json
import secrets
import hashlib
import hmac
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from werkzeug.security import check_password_hash, generate_password_hash
from flask import current_app


def _token_hash_secret(purpose):
    secret = None
    try:
        secret = current_app.config.get('SECRET_KEY')
    except RuntimeError:
        secret = None
    secret = secret or os.environ.get('SECRET_KEY') or os.environ.get('PASSWORD_SEED')
    if not secret:
        secret = 'walter-development-token-hash-key'
    return f'{purpose}:{secret}'.encode()


def _hmac_token_digest(token, purpose):
    return hmac.new(_token_hash_secret(purpose), token.encode(), hashlib.sha256).hexdigest()


def _legacy_token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

# Permission groups and default role permissions
PERMISSION_GROUPS = {
    'accounts': {
        'register': 'Register accounts when public registration is unavailable',
        'authenticate': 'Authenticate and reset a password',
        'manage_self': 'Manage personal settings and Discord link',
        'api_keys.revoke_self': 'Revoke a personally owned API key',
    },
    'messages': {
        'use': 'Read, send, and reply to personal messages',
    },
    'tournaments': {
        'manage': 'Create and manage tournaments',
        'manage_cube_owner': 'Assign the cube owner and configure automatic bye exemption',
        'grant_byes': 'Grant or revoke earned opening Swiss byes',
        'manage_linked_seating': 'Enable or disable linked seating for a tournament player',
        'link_seating': 'Link your seat to another eligible tournament player',
        'join': 'Join tournaments',
        'approve_join': 'Approve tournament join requests',
        'bulk_manage': 'Bulk edit tournaments',
        'delete_leagues': 'Delete leagues',
        'view_self': 'View tournaments you have joined',
    },
    'venues': {
        'delete': 'Remove venues and detach their events',
        'manage': 'Create and manage venues, vendors, and artists',
    },
    'users': {
        'manage': 'Manage users',
        'revoke_api_keys': 'Revoke API keys in User Management',
        'manage_admins': 'Manage admin level users',
        'search': 'Search the user directory',
        'view_hidden': 'View users marked as hidden',
    },
    'reports': {
        'submit': 'Submit bug and player reports',
    },
    'leagues': {
        'complete': 'Mark leagues complete and reopen them',
        'view': 'View available leagues',
        'cube_vote': 'View and submit league cube votes',
    },
    'decks': {
        'manage_self': 'Create and update your own deck',
        'view': 'View other players’ tournament decks',
    },
    'matches': {
        'report_self': 'Report your own match and drop yourself',
        'report_all': 'View and report every match in a round',
    },
    'media': {
        'view': 'View uploaded media and permitted cube images',
    },
    'admin': {
        'panel': 'Access admin panel',
        'permissions': 'Manage roles and permissions',
        'login_audit': 'Audit failed login attempts',
        'unblacklist': 'Unblacklist IP addresses and browser fingerprints',
        'ip_blacklist': 'Manage blacklisted IP addresses',
        'site_settings': 'Manage site settings and registration invites',
        'api_keys': 'Create API keys',
    },
}


def all_permission_keys():
    keys = []
    for cat, perms in PERMISSION_GROUPS.items():
        for perm in perms:
            keys.append(f"{cat}.{perm}")
    return keys


DEFAULT_ROLE_PERMISSIONS = {
    'admin': {key: True for key in all_permission_keys()},
    'manager': {
        'accounts.register': True,
        'tournaments.manage': True,
        'users.manage': True,
        'tournaments.approve_join': True,
        'venues.manage': True,
    },
    'venue judge': {
        'tournaments.manage': True,
        'users.manage': True,
        'tournaments.approve_join': True,
        'venues.manage': True,
    },
    'event head judge': {
        'tournaments.manage': True,
        'users.manage': True,
        'tournaments.approve_join': True,
        'venues.manage': True,
    },
    'floor judge': {
        'users.manage': True,
        'tournaments.approve_join': True,
    },
    'user': {
        'tournaments.join': True,
    },
}

_ALL_ROLE_PERMISSION_KEYS = {
    'accounts.authenticate',
    'accounts.manage_self',
    'accounts.api_keys.revoke_self',
    'messages.use',
    'reports.submit',
    'leagues.view',
    'leagues.cube_vote',
    'tournaments.link_seating',
    'tournaments.view_self',
    'decks.manage_self',
    'matches.report_self',
    'media.view',
}

for role_permissions in DEFAULT_ROLE_PERMISSIONS.values():
    role_permissions.update({key: True for key in _ALL_ROLE_PERMISSION_KEYS})
for role_name in ('admin', 'manager', 'venue judge', 'event head judge'):
    DEFAULT_ROLE_PERMISSIONS[role_name]['users.search'] = True
    DEFAULT_ROLE_PERMISSIONS[role_name]['decks.view'] = True
    DEFAULT_ROLE_PERMISSIONS[role_name]['tournaments.manage_cube_owner'] = True
    DEFAULT_ROLE_PERMISSIONS[role_name]['tournaments.grant_byes'] = True
    DEFAULT_ROLE_PERMISSIONS[role_name]['matches.report_all'] = True
DEFAULT_ROLE_PERMISSIONS['manager']['leagues.complete'] = True




def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)

DEFAULT_ROLE_LEVELS = {
    'admin': 0,
    'manager': 100,
    'venue judge': 200,
    'event head judge': 300,
    'floor judge': 400,
    'user': 500,
}

SCOPE_LEVELS = {'global': 0, 'venue': 1, 'league': 1, 'tournament': 2}


class Role(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)
    permissions = db.Column(db.Text, nullable=False, default='{}')
    level = db.Column(db.Integer, nullable=False, default=500)

    def permissions_dict(self):
        return json.loads(self.permissions or '{}')


class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    # Legacy players may have no email. Bulk-created players set a password by email.
    email = db.Column(db.String(255), unique=True, nullable=True)
    name = db.Column(db.String(120), nullable=False)
    first_name = db.Column(db.String(80), nullable=True)
    last_name = db.Column(db.String(80), nullable=True)
    password_hash = db.Column(db.Text, nullable=True)
    salt = db.Column(db.String(32), nullable=True)
    is_admin = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=utc_now)
    notes = db.Column(db.Text, nullable=True)
    role_id = db.Column(db.Integer, db.ForeignKey('role.id'))
    role = db.relationship('Role')
    break_end = db.Column(db.DateTime, nullable=True)
    public_key = db.Column(db.LargeBinary, nullable=True)
    private_key_encrypted = db.Column(db.LargeBinary, nullable=True)
    private_key_salt = db.Column(db.LargeBinary, nullable=True)
    private_key_nonce = db.Column(db.LargeBinary, nullable=True)
    permission_overrides = db.Column(db.Text, nullable=True)
    failed_login_count = db.Column(db.Integer, nullable=False, default=0)
    locked_at = db.Column(db.DateTime, nullable=True)
    lock_reason = db.Column(db.Text, nullable=True)
    color_mode = db.Column(db.String(10), nullable=False, default='light')
    discord_username = db.Column(db.String(120), nullable=True)
    discord_user_id = db.Column(db.String(32), unique=True, nullable=True)
    discord_authorization_token_hash = db.Column(db.String(64), nullable=True)
    discord_connection_blocked = db.Column(db.Boolean, nullable=False, default=False)
    inline_match_reporting = db.Column(db.Boolean, nullable=False, default=False)
    hidden = db.Column(db.Boolean, nullable=False, default=False)

    @staticmethod
    def hash_discord_authorization_token(token):
        return _hmac_token_digest(token, 'discord-authorization')

    @staticmethod
    def legacy_discord_authorization_token_hash(token):
        return _legacy_token_digest(token)

    def set_discord_authorization_token(self, token):
        self.discord_authorization_token_hash = self.hash_discord_authorization_token(token)

    def check_discord_authorization_token(self, token):
        if not self.discord_authorization_token_hash:
            return False
        token_hash = self.hash_discord_authorization_token(token)
        legacy_hash = self.legacy_discord_authorization_token_hash(token)
        return secrets.compare_digest(self.discord_authorization_token_hash, token_hash) or secrets.compare_digest(
            self.discord_authorization_token_hash, legacy_hash
        )

    def set_password(self, pw, *, unlock=True):
        self.salt = 'werkzeug'
        self.password_hash = generate_password_hash(pw)
        self.failed_login_count = 0
        if unlock:
            self.locked_at = None
            self.lock_reason = None

    def check_password(self, pw):
        if not self.password_hash:
            return False
        return check_password_hash(self.password_hash, pw)

    def generate_keys(self, password):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        public_pem = public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        private_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        salt = os.urandom(16)
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=390000)
        key = kdf.derive(password.encode())
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        enc = aesgcm.encrypt(nonce, private_pem, None)
        self.public_key = public_pem
        self.private_key_encrypted = enc
        self.private_key_salt = salt
        self.private_key_nonce = nonce

    def decrypt_private_key(self, password):
        if not self.private_key_encrypted or not self.private_key_salt or not self.private_key_nonce:
            return None
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self.private_key_salt,
            iterations=390000,
        )
        key = kdf.derive(password.encode())
        aesgcm = AESGCM(key)
        private_pem = aesgcm.decrypt(self.private_key_nonce, self.private_key_encrypted, None)
        return private_pem

    def permission_overrides_dict(self):
        try:
            return json.loads(self.permission_overrides or '{}')
        except Exception:
            return {}

    def _derived_scopes(self):
        """Return scopes earned from administrator, player, and judge relationships."""
        if self.is_admin or (self.role and self.role.name == 'admin'):
            return {('global', None)}
        scopes = set()
        for assignment in self.explicit_scope_assignments:
            scopes.add((assignment.scope_type, assignment.scope_id))
        for assignment in self.scoped_role_assignments:
            scopes.add((assignment.scope_type, assignment.scope_id))
        for entry in self.tournament_entries:
            scopes.add(('tournament', entry.tournament_id))
        for membership in db.session.query(LeaguePlayer).filter_by(user_id=self.id).all():
            scopes.add(('league', membership.league_id))
        judged = db.session.query(Tournament).filter(
            (Tournament.head_judge_id == self.id) | Tournament.floor_judges.contains(f'[{self.id}]')
            | Tournament.floor_judges.contains(f', {self.id}]') | Tournament.floor_judges.contains(f'[{self.id},')
            | Tournament.floor_judges.contains(f', {self.id},')
        ).all()
        # JSON text is legacy storage; confirm membership to avoid substring matches.
        for tournament in judged:
            if tournament.head_judge_id == self.id or self.id in tournament.floor_judge_ids():
                scopes.add(('tournament', tournament.id))
        return scopes

    def has_scope(self, scope_type, scope_id=None):
        if scope_type not in SCOPE_LEVELS:
            return False
        scopes = self._derived_scopes()
        if ('global', None) in scopes:
            return True
        if (scope_type, scope_id) in scopes:
            return True
        if scope_type == 'tournament':
            tournament = db.session.get(Tournament, scope_id)
            return bool(tournament and (
                (tournament.venue_id and ('venue', tournament.venue_id) in scopes)
                or (tournament.league_id and ('league', tournament.league_id) in scopes)
            ))
        return False

    def _applicable_grants(self, key, scope_type, scope_id):
        candidates = [(scope_type, scope_id)]
        if scope_type == 'tournament':
            tournament = db.session.get(Tournament, scope_id)
            if tournament:
                if tournament.venue_id:
                    candidates.append(('venue', tournament.venue_id))
                if tournament.league_id:
                    candidates.append(('league', tournament.league_id))
        candidates.extend([('global', None), (None, None)])
        grants = list(self.permission_grants)
        if self.role:
            grants.extend(self.role.permission_grants)
        grants = [g for g in grants if g.permission == key and (g.scope_type, g.scope_id) in candidates]
        return sorted(
            grants,
            key=lambda grant: (
                SCOPE_LEVELS.get(grant.scope_type, -1),
                grant.user_id is not None,
                grant.effect == 'deny',
            ),
            reverse=True,
        )

    def has_permission(self, key, scope_type=None, scope_id=None):
        if self.is_admin:
            return True
        if scope_type is not None:
            if not self.has_scope(scope_type, scope_id):
                return False
            grants = self._applicable_grants(key, scope_type, scope_id)
            if grants:
                return grants[0].effect == 'allow'
            scoped_roles = [
                assignment.role for assignment in self.scoped_role_assignments
                if (assignment.scope_type, assignment.scope_id) in {
                    (scope_type, scope_id),
                    *(
                        [('venue', db.session.get(Tournament, scope_id).venue_id),
                         ('league', db.session.get(Tournament, scope_id).league_id)]
                        if scope_type == 'tournament' and db.session.get(Tournament, scope_id) else []
                    ),
                }
            ]
            if any(role.permissions_dict().get(key, False) for role in scoped_roles):
                return True
        else:
            grants = self._applicable_grants(key, None, None)
            if grants:
                return grants[0].effect == 'allow'
        overrides = self.permission_overrides_dict()
        if key in overrides:
            return overrides.get(key) == 'allow'
        if not self.role:
            return False
        return self.role.permissions_dict().get(key, False)

    def can_grant(self, target_role, permission, scope_type, scope_id=None):
        """Enforce role, scope, and permission anti-escalation for a grantor."""
        if not self.role or not target_role or target_role.level < self.role.level:
            return False
        if scope_type is None:
            return scope_id is None and self.has_permission(permission)
        if scope_type == 'global' and not self.is_admin:
            return False
        return self.has_scope(scope_type, scope_id) and self.has_permission(permission, scope_type, scope_id)

    def assign_scope(self, target, scope_type, scope_id=None, source='explicit'):
        if scope_type not in SCOPE_LEVELS or source not in {'explicit', 'inherited', 'manager', 'judge', 'player'}:
            raise ValueError('Invalid scope assignment')
        if scope_type == 'global' and (scope_id is not None or not target.role or target.role.name != 'admin'):
            raise PermissionError('Only administrators may hold global scope')
        if not self.role or not target.role or target.role.level < self.role.level:
            raise PermissionError('Cannot assign scope to a higher role')
        if not self.has_scope(scope_type, scope_id):
            raise PermissionError('Cannot assign a scope the grantor does not hold')
        assignment = ScopeAssignment.query.filter_by(
            user_id=target.id, scope_type=scope_type, scope_id=scope_id
        ).first()
        if assignment is None:
            assignment = ScopeAssignment(
                user=target, scope_type=scope_type, scope_id=scope_id, source=source
            )
            db.session.add(assignment)
        return assignment

    def grant_permission(self, target, permission, scope_type, scope_id=None, effect='allow'):
        if permission not in all_permission_keys() or effect not in {'allow', 'deny'}:
            raise ValueError('Invalid permission grant')
        if not self.can_grant(target.role, permission, scope_type, scope_id):
            raise PermissionError('Grant exceeds the grantor role, scope, or permissions')
        grant = PermissionGrant.query.filter_by(
            user_id=target.id,
            permission=permission,
            scope_type=scope_type,
            scope_id=scope_id,
        ).first()
        if grant is None:
            grant = PermissionGrant(
                user=target,
                permission=permission,
                scope_type=scope_type,
                scope_id=scope_id,
                granted_by=self,
            )
            db.session.add(grant)
        grant.effect = effect
        grant.granted_by = self
        return grant

    def grant_role_permission(self, target_role, permission, scope_type, scope_id=None, effect='allow'):
        if permission not in all_permission_keys() or effect not in {'allow', 'deny'}:
            raise ValueError('Invalid permission grant')
        if not self.can_grant(target_role, permission, scope_type, scope_id):
            raise PermissionError('Grant exceeds the grantor role, scope, or permissions')
        grant = PermissionGrant.query.filter_by(
            role_id=target_role.id,
            permission=permission,
            scope_type=scope_type,
            scope_id=scope_id,
        ).first()
        if grant is None:
            grant = PermissionGrant(
                role=target_role,
                permission=permission,
                scope_type=scope_type,
                scope_id=scope_id,
                granted_by=self,
            )
            db.session.add(grant)
        grant.effect = effect
        grant.granted_by = self
        return grant


class ScopeAssignment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    scope_type = db.Column(db.String(20), nullable=False)
    scope_id = db.Column(db.Integer, nullable=True)
    source = db.Column(db.String(20), nullable=False, default='explicit')

    user = db.relationship('User', backref=db.backref('explicit_scope_assignments', cascade='all, delete-orphan'))
    __table_args__ = (UniqueConstraint('user_id', 'scope_type', 'scope_id', name='_user_scope_uc'),)


class ScopedRoleAssignment(db.Model):
    """A role held only within a venue, league, or tournament scope."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    role_id = db.Column(db.Integer, db.ForeignKey('role.id'), nullable=False)
    scope_type = db.Column(db.String(20), nullable=False)
    scope_id = db.Column(db.Integer, nullable=False)

    user = db.relationship('User', backref=db.backref('scoped_role_assignments', cascade='all, delete-orphan'))
    role = db.relationship('Role')
    __table_args__ = (
        UniqueConstraint('user_id', 'role_id', 'scope_type', 'scope_id', name='_user_role_scope_uc'),
    )


class PermissionGrant(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    role_id = db.Column(db.Integer, db.ForeignKey('role.id'), nullable=True)
    permission = db.Column(db.String(100), nullable=False)
    effect = db.Column(db.String(10), nullable=False, default='allow')
    scope_type = db.Column(db.String(20), nullable=True)
    scope_id = db.Column(db.Integer, nullable=True)
    granted_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)

    user = db.relationship('User', foreign_keys=[user_id], backref=db.backref('permission_grants', cascade='all, delete-orphan'))
    role = db.relationship('Role', backref=db.backref('permission_grants', cascade='all, delete-orphan'))
    granted_by = db.relationship('User', foreign_keys=[granted_by_id])
    __table_args__ = (
        CheckConstraint('(user_id IS NULL) != (role_id IS NULL)', name='_permission_grant_one_principal'),
        UniqueConstraint('user_id', 'permission', 'scope_type', 'scope_id', name='_user_permission_scope_uc'),
        UniqueConstraint('role_id', 'permission', 'scope_type', 'scope_id', name='_role_permission_scope_uc'),
    )


class ApiKey(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    name = db.Column(db.String(120), nullable=False)
    key_hash = db.Column(db.String(64), unique=True, nullable=False)
    prefix = db.Column(db.String(16), nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now)
    last_used_at = db.Column(db.DateTime, nullable=True)
    revoked_at = db.Column(db.DateTime, nullable=True)
    created_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)

    user = db.relationship('User', foreign_keys=[user_id], backref=db.backref('api_keys', cascade='all, delete-orphan'))
    created_by = db.relationship('User', foreign_keys=[created_by_id])

    @staticmethod
    def hash_token(token):
        return _hmac_token_digest(token, 'api-key')

    @staticmethod
    def legacy_hash_token(token):
        return _legacy_token_digest(token)

    @classmethod
    def create_token(cls):
        return 'wlt_' + secrets.token_urlsafe(32)

    @classmethod
    def from_token(cls, token, user, name, created_by=None):
        return cls(
            user=user,
            name=name,
            key_hash=cls.hash_token(token),
            prefix=token[:12],
            created_by=created_by,
        )


class BadLoginAttempt(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), nullable=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    ip_address = db.Column(db.String(64), nullable=False)
    user_agent = db.Column(db.Text, nullable=True)
    result = db.Column(db.String(50), nullable=False, default='bad_password')
    created_at = db.Column(db.DateTime, default=utc_now)

    user = db.relationship('User')


class BlacklistedIP(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(64), unique=True, nullable=False)
    reason = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now)
    created_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True)

    created_by = db.relationship('User')


class BlacklistedFingerprint(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    fingerprint = db.Column(db.String(64), unique=True, nullable=False)
    source_ip = db.Column(db.String(64), nullable=True)
    reason = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now)
    created_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True)

    created_by = db.relationship('User')


class SiteSetting(db.Model):
    key = db.Column(db.String(100), primary_key=True)
    value = db.Column(db.Text, nullable=False, default='')
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now)
    updated_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)

    updated_by = db.relationship('User')


class PasswordSetup(db.Model):
    """A bulk-created account requires a verified password until this row is removed."""
    user_id = db.Column(db.Integer, db.ForeignKey('user.id', ondelete='CASCADE'), primary_key=True)
    code_hash = db.Column(db.String(64), nullable=True)
    sent_at = db.Column(db.DateTime, nullable=True)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    user = db.relationship('User', backref=db.backref('password_setup', uselist=False, cascade='all, delete-orphan'))


class RegistrationInvite(db.Model):
    invited_by = db.Column(db.String(120), nullable=True)
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), nullable=False)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    created_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now)
    expires_at = db.Column(db.DateTime, nullable=True)
    used_at = db.Column(db.DateTime, nullable=True)
    used_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    status = db.Column(db.String(20), nullable=False, default='sent')

    created_by = db.relationship('User', foreign_keys=[created_by_id])
    used_by = db.relationship('User', foreign_keys=[used_by_id])


class PasswordResetToken(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now)
    expires_at = db.Column(db.DateTime, nullable=False)
    used_at = db.Column(db.DateTime, nullable=True)

    user = db.relationship('User')


class PendingRegistration(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.Text, nullable=False)
    salt = db.Column(db.String(32), nullable=False)
    verification_pin = db.Column(db.String(6), nullable=False)
    verification_token_hash = db.Column(db.String(64), unique=True, nullable=True)
    invite_id = db.Column(db.Integer, db.ForeignKey('registration_invite.id'), nullable=True)
    tournament_id = db.Column(db.Integer, db.ForeignKey('tournament.id'), nullable=True)
    tournament_passcode = db.Column(db.String(4), nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now)
    expires_at = db.Column(db.DateTime, nullable=False)

    tournament = db.relationship('Tournament')
    invite = db.relationship('RegistrationInvite')

    def set_password(self, pw):
        self.salt = 'werkzeug'
        self.password_hash = generate_password_hash(pw)

    def check_password(self, pw):
        return check_password_hash(self.password_hash, pw)

    @staticmethod
    def generate_pin():
        return f"{secrets.randbelow(1000000):06d}"


class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    recipient_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    key_encrypted = db.Column(db.LargeBinary, nullable=False)
    sender_key_encrypted = db.Column(db.LargeBinary, nullable=True)
    title_encrypted = db.Column(db.LargeBinary, nullable=False)
    title_nonce = db.Column(db.LargeBinary, nullable=False)
    body_encrypted = db.Column(db.LargeBinary, nullable=False)
    body_nonce = db.Column(db.LargeBinary, nullable=False)
    sent_at = db.Column(db.DateTime, default=utc_now)
    is_read = db.Column(db.Boolean, default=False)

    sender = db.relationship('User', foreign_keys=[sender_id])
    recipient = db.relationship('User', foreign_keys=[recipient_id])


class Report(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    reporter_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    reported_user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    report_type = db.Column(db.String(20), nullable=False)
    description = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), default='open')
    created_at = db.Column(db.DateTime, default=utc_now)
    is_read = db.Column(db.Boolean, default=False)
    assigned_to_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    actions_taken = db.Column(db.Text, nullable=True)

    reporter = db.relationship('User', foreign_keys=[reporter_id])
    reported_user = db.relationship('User', foreign_keys=[reported_user_id])
    assigned_to = db.relationship('User', foreign_keys=[assigned_to_id])


class Tournament(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    format = db.Column(db.String(50), nullable=False)  # Commander, Draft, Constructed
    old_school_point_value = db.Column(db.Integer, nullable=True)
    structure = db.Column(db.String(20), default='swiss')  # swiss or single_elim
    cut = db.Column(db.String(10), default='none')     # none, top8, top4
    pairing_type = db.Column(db.String(20), default='swiss')  # swiss, round_robin
    pairing_options = db.Column(db.Text, nullable=True)
    rules_enforcement_level = db.Column(db.String(20), default='None')
    cube_owner_id = db.Column(db.Integer, db.ForeignKey('user.id', ondelete='SET NULL'), nullable=True)
    cube_owner = db.relationship('User', foreign_keys=[cube_owner_id])
    cube_owner_bye_exempt = db.Column(db.Boolean, nullable=False, default=False)
    is_cube = db.Column(db.Boolean, default=False)
    rounds_override = db.Column(db.Integer, nullable=True)
    start_table_number = db.Column(db.Integer, default=1)
    created_at = db.Column(db.DateTime, default=utc_now)
    # Comma separated points for Commander: first, second, third, fourth, draw
    commander_points = db.Column(db.String(50), default='3,2,1,0,1')
    guid = db.Column(db.String(36), unique=True, default=lambda: str(uuid.uuid4()))
    round_length = db.Column(db.Integer, default=50)
    draft_time = db.Column(db.Integer, nullable=True)
    deck_build_time = db.Column(db.Integer, nullable=True)
    # Optional scheduled start time for tournament
    start_time = db.Column(db.DateTime, nullable=True)
    started_at = db.Column(db.DateTime, nullable=True)
    ended_at = db.Column(db.DateTime, nullable=True)
    manually_completed = db.Column(db.Boolean, default=False)
    # Judge assignments
    head_judge_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    floor_judges = db.Column(db.Text, default='[]')  # store list of user ids as JSON
    round_timer_end = db.Column(db.DateTime, nullable=True)
    draft_timer_end = db.Column(db.DateTime, nullable=True)
    deck_timer_end = db.Column(db.DateTime, nullable=True)
    round_timer_remaining = db.Column(db.Integer, nullable=True)
    draft_timer_remaining = db.Column(db.Integer, nullable=True)
    deck_timer_remaining = db.Column(db.Integer, nullable=True)
    passcode = db.Column(db.String(4), nullable=False, default=lambda: f"{secrets.randbelow(10000):04d}")
    join_requires_approval = db.Column(db.Boolean, default=False)
    player_cap = db.Column(db.Integer, nullable=True)
    league_id = db.Column(db.Integer, db.ForeignKey('league.id'), nullable=True)
    venue_id = db.Column(db.Integer, db.ForeignKey('venue.id'), nullable=True)

    league = db.relationship('League', backref=db.backref('tournaments', lazy=True))
    venue = db.relationship('Venue', backref=db.backref('tournaments', lazy=True))
    head_judge = db.relationship('User', foreign_keys=[head_judge_id])

    def floor_judge_ids(self):
        """Return list of user IDs assigned as floor judges."""
        try:
            return json.loads(self.floor_judges or '[]')
        except Exception:
            return []


class Venue(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    address = db.Column(db.Text, nullable=True)
    website = db.Column(db.Text, nullable=True)
    notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now)


vendor_venues = db.Table(
    'vendor_venue',
    db.Column('vendor_id', db.Integer, db.ForeignKey('vendor.id', ondelete='CASCADE'), primary_key=True),
    db.Column('venue_id', db.Integer, db.ForeignKey('venue.id', ondelete='CASCADE'), primary_key=True),
)


artist_venues = db.Table(
    'artist_venue',
    db.Column('artist_id', db.Integer, db.ForeignKey('artist_profile.id', ondelete='CASCADE'), primary_key=True),
    db.Column('venue_id', db.Integer, db.ForeignKey('venue.id', ondelete='CASCADE'), primary_key=True),
)


class Vendor(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    website = db.Column(db.Text, nullable=True)
    booth_number = db.Column(db.String(50), nullable=True)
    services_provided = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now)

    venues = db.relationship(
        'Venue', secondary=vendor_venues,
        backref=db.backref('vendors', lazy=True),
    )


class ArtistProfile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    website = db.Column(db.Text, nullable=True)
    booth_number = db.Column(db.String(50), nullable=True)
    services_provided = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now)

    venues = db.relationship(
        'Venue', secondary=artist_venues,
        backref=db.backref('artists', lazy=True),
    )

class ApiLog(db.Model):
    __bind_key__ = 'logs'
    id = db.Column(db.Integer, primary_key=True)
    method = db.Column(db.String(12), nullable=False)
    path = db.Column(db.Text, nullable=False)
    query_string = db.Column(db.Text, nullable=True)
    status_code = db.Column(db.Integer, nullable=True)
    request_headers = db.Column(db.Text, nullable=True)
    request_body = db.Column(db.Text, nullable=True)
    response_body = db.Column(db.Text, nullable=True)
    error = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, default=utc_now)
    duration_ms = db.Column(db.Integer, nullable=True)
    api_key_id = db.Column(db.Integer, nullable=True)
    api_user_id = db.Column(db.Integer, nullable=True)
    ip_address = db.Column(db.String(64), nullable=True)
    user_agent = db.Column(db.Text, nullable=True)


class SiteLog(db.Model):
    __bind_key__ = 'logs'
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(200), nullable=False)
    result = db.Column(db.String(200), nullable=False)
    error = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, default=utc_now)
    user_id = db.Column(db.Integer, nullable=True)
    ip_address = db.Column(db.String(64), nullable=True)
    # relationship loaded manually to avoid cross-db foreign key

class TournamentLog(db.Model):
    __bind_key__ = 'logs'
    id = db.Column(db.Integer, primary_key=True)
    tournament_id = db.Column(db.Integer, nullable=False)
    action = db.Column(db.String(200), nullable=False)
    result = db.Column(db.String(200), nullable=False)
    error = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, default=utc_now)
    user_id = db.Column(db.Integer, nullable=True)
    # relationship loaded manually to avoid cross-db foreign key

class TournamentPlayer(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    tournament_id = db.Column(db.Integer, db.ForeignKey('tournament.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    # An enabled entry has either an unused private code or a reciprocal link.
    seating_code = db.Column(db.String(6), nullable=True)
    linked_player_id = db.Column(db.Integer, nullable=True)
    granted_byes = db.Column(db.Integer, nullable=False, default=0)
    # Cached totals for speed (recomputed in standings anyway)
    points = db.Column(db.Integer, default=0)  # 3 for win, 1 for draw, 0 for loss
    game_wins = db.Column(db.Integer, default=0)
    game_losses = db.Column(db.Integer, default=0)
    game_draws = db.Column(db.Integer, default=0)
    dropped = db.Column(db.Boolean, default=False)

    tournament = db.relationship(
        'Tournament',
        backref=db.backref('players', cascade='all, delete-orphan')
    )
    user = db.relationship(
        'User',
        backref=db.backref('tournament_entries', cascade='all, delete-orphan')
    )

    __table_args__ = (
        UniqueConstraint('tournament_id', 'user_id', name='_tournament_user_uc'),
        UniqueConstraint('tournament_id', 'seating_code', name='_tournament_seating_code_uc'),
    )


class TournamentPlayerDeck(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    tournament_player_id = db.Column(
        db.Integer,
        db.ForeignKey('tournament_player.id'),
        nullable=False,
        unique=True,
    )
    source = db.Column(db.String(20), nullable=False)
    mainboard = db.Column(db.Text, nullable=True)
    sideboard = db.Column(db.Text, nullable=True)
    raw_text = db.Column(db.Text, nullable=True)
    moxfield_url = db.Column(db.Text, nullable=True)
    image_path = db.Column(db.String(200), nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now)
    is_submitted = db.Column(db.Boolean, default=False)
    submitted_at = db.Column(db.DateTime, nullable=True)

    tournament_player = db.relationship(
        'TournamentPlayer',
        backref=db.backref(
            'deck',
            cascade='all, delete-orphan',
            uselist=False,
            single_parent=True,
        ),
    )

    def mainboard_cards(self):
        try:
            return json.loads(self.mainboard or '[]')
        except Exception:
            return []

    def sideboard_cards(self):
        try:
            return json.loads(self.sideboard or '[]')
        except Exception:
            return []

    def total_mainboard(self):
        return sum(card.get('count', 0) for card in self.mainboard_cards())

    def total_sideboard(self):
        return sum(card.get('count', 0) for card in self.sideboard_cards())


class TournamentJoinRequest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    tournament_id = db.Column(db.Integer, db.ForeignKey('tournament.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    status = db.Column(db.String(20), default='pending')
    created_at = db.Column(db.DateTime, default=utc_now)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now)
    note = db.Column(db.Text, nullable=True)
    approved_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)

    tournament = db.relationship(
        'Tournament',
        backref=db.backref('join_requests', cascade='all, delete-orphan')
    )
    user = db.relationship('User', foreign_keys=[user_id])
    approved_by = db.relationship('User', foreign_keys=[approved_by_id])

class Round(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    tournament_id = db.Column(db.Integer, db.ForeignKey('tournament.id'), nullable=False)
    number = db.Column(db.Integer, nullable=False)

    tournament = db.relationship(
        'Tournament',
        backref=db.backref('rounds', cascade='all, delete-orphan')
    )

class MatchResult(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    player1_wins = db.Column(db.Integer, default=0)
    player2_wins = db.Column(db.Integer, default=0)
    draws = db.Column(db.Integer, default=0)
    # Commander placements; 1-4. If match is a draw, set is_draw True.
    p1_place = db.Column(db.Integer, nullable=True)
    p2_place = db.Column(db.Integer, nullable=True)
    p3_place = db.Column(db.Integer, nullable=True)
    p4_place = db.Column(db.Integer, nullable=True)
    is_draw = db.Column(db.Boolean, default=False)

class Match(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    round_id = db.Column(db.Integer, db.ForeignKey('round.id'), nullable=False)
    player1_id = db.Column(db.Integer, db.ForeignKey('tournament_player.id'), nullable=False)
    player2_id = db.Column(db.Integer, db.ForeignKey('tournament_player.id'), nullable=True)  # None means BYE
    # Commander pods can have up to four players
    player3_id = db.Column(db.Integer, db.ForeignKey('tournament_player.id'), nullable=True)
    player4_id = db.Column(db.Integer, db.ForeignKey('tournament_player.id'), nullable=True)
    table_number = db.Column(db.Integer, nullable=False)
    completed = db.Column(db.Boolean, default=False)
    result_id = db.Column(db.Integer, db.ForeignKey('match_result.id'), nullable=True)

    round = db.relationship(
        'Round',
        backref=db.backref('matches', cascade='all, delete-orphan')
    )
    player1 = db.relationship('TournamentPlayer', foreign_keys=[player1_id])
    player2 = db.relationship('TournamentPlayer', foreign_keys=[player2_id])
    player3 = db.relationship('TournamentPlayer', foreign_keys=[player3_id])
    player4 = db.relationship('TournamentPlayer', foreign_keys=[player4_id])
    result = db.relationship(
        'MatchResult',
        backref=db.backref('match', uselist=False),
        cascade='all, delete-orphan',
        single_parent=True,
        uselist=False,
    )

    __table_args__ = (UniqueConstraint('round_id', 'table_number', name='_round_table_uc'),)

class League(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    start_date = db.Column(db.Date, nullable=True)
    end_date = db.Column(db.Date, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    is_cube_league = db.Column(db.Boolean, default=False)
    scoring_system = db.Column(db.String(20), nullable=False, default='personal_best')
    scoring_percentage = db.Column(db.Integer, nullable=False, default=75)
    glicko_enabled = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, default=utc_now)


class LeaguePlayer(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    league_id = db.Column(db.Integer, db.ForeignKey('league.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now)

    league = db.relationship('League', backref=db.backref('players', cascade='all, delete-orphan'))
    user = db.relationship('User')

    __table_args__ = (UniqueConstraint('league_id', 'user_id', name='_league_user_uc'),)


class LeagueResult(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    league_id = db.Column(db.Integer, db.ForeignKey('league.id'), nullable=False)
    tournament_id = db.Column(db.Integer, db.ForeignKey('tournament.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    points = db.Column(db.Integer, default=0)
    wins = db.Column(db.Integer, default=0)
    draws = db.Column(db.Integer, default=0)
    losses = db.Column(db.Integer, default=0)
    deck_archetype = db.Column(db.String(120), nullable=True)
    imported_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now)

    league = db.relationship('League', backref=db.backref('results', cascade='all, delete-orphan'))
    tournament = db.relationship('Tournament')
    user = db.relationship('User')

    __table_args__ = (UniqueConstraint('league_id', 'tournament_id', 'user_id', name='_league_tournament_user_uc'),)


class LeagueCube(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    league_id = db.Column(db.Integer, db.ForeignKey('league.id'), nullable=False)
    cube_cobra_url = db.Column(db.Text, nullable=False)
    title = db.Column(db.String(250), nullable=False)
    image_url = db.Column(db.Text, nullable=True)
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now)

    league = db.relationship('League', backref=db.backref('cubes', cascade='all, delete-orphan'))
    owner = db.relationship('User')


class LeaguePlayDate(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    league_id = db.Column(db.Integer, db.ForeignKey('league.id'), nullable=False)
    play_date = db.Column(db.Date, nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=utc_now)

    league = db.relationship('League', backref=db.backref('play_dates', cascade='all, delete-orphan'))

    __table_args__ = (UniqueConstraint('league_id', 'play_date', name='_league_play_date_uc'),)


class LeaguePlayDateCube(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    play_date_id = db.Column(db.Integer, db.ForeignKey('league_play_date.id'), nullable=False)
    cube_id = db.Column(db.Integer, db.ForeignKey('league_cube.id'), nullable=False)

    play_date = db.relationship('LeaguePlayDate', backref=db.backref('available_cubes', cascade='all, delete-orphan'))
    cube = db.relationship('LeagueCube')

    __table_args__ = (UniqueConstraint('play_date_id', 'cube_id', name='_league_play_date_cube_uc'),)


class LeagueCubeVote(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    league_id = db.Column(db.Integer, db.ForeignKey('league.id'), nullable=False)
    play_date_id = db.Column(db.Integer, db.ForeignKey('league_play_date.id'), nullable=False)
    cube_id = db.Column(db.Integer, db.ForeignKey('league_cube.id'), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    votes = db.Column(db.Integer, default=0)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now)

    league = db.relationship('League', backref=db.backref('cube_votes', cascade='all, delete-orphan'))
    play_date = db.relationship('LeaguePlayDate', backref=db.backref('votes', cascade='all, delete-orphan'))
    cube = db.relationship('LeagueCube')
    user = db.relationship('User')

    __table_args__ = (UniqueConstraint('play_date_id', 'cube_id', 'user_id', name='_league_cube_vote_uc'),)


class LeagueCubeDiscordPoll(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    league_id = db.Column(db.Integer, db.ForeignKey('league.id'), nullable=False)
    play_date_id = db.Column(db.Integer, db.ForeignKey('league_play_date.id'), nullable=False)
    channel_id = db.Column(db.String(32), nullable=False)
    message_id = db.Column(db.String(32), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now)

    league = db.relationship('League', backref=db.backref('cube_discord_polls', cascade='all, delete-orphan'))
    play_date = db.relationship('LeaguePlayDate', backref=db.backref('discord_polls', cascade='all, delete-orphan'))


class LostFoundItem(db.Model):
    __bind_key__ = 'media'
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), default='unclaimed')
    venue_id = db.Column(db.Integer, nullable=True)
    location = db.Column(db.String(200), nullable=True)
    image_path = db.Column(db.String(500), nullable=True)
    reporter_name = db.Column(db.String(120), nullable=True)
    reporter_contact = db.Column(db.String(200), nullable=True)
    created_at = db.Column(db.DateTime, default=utc_now)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now)
