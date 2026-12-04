import base64
import json
import time

import requests
import urllib3

from bookmark.settings import (
    INETPORTAL_BASE_URL,
    INETPORTAL_USERNAME,
    INETPORTAL_PASSWORD,
)

urllib3.disable_warnings()

# Renew the token a bit before it really expires
TOKEN_EXPIRY_MARGIN = 60


class InetPortalV2:
    def __init__(self):

        self.base_url = INETPORTAL_BASE_URL
        self.username = INETPORTAL_USERNAME
        self.password = INETPORTAL_PASSWORD

        # Headers
        self.headers = {
            'accept': 'application/json',
            'Content-Type': 'application/json'
        }

        self.connection_args = {
            'proxies': {'https': None},
            'headers': self.headers,
            'verify': False,
            'timeout': 60,
        }

        # Current session token, renewed automatically when it expires
        self.token = None
        self.token_expires_at = None

    # # Login / Token
    def get_token(self):

        self.connection_args['headers'] = {
            'accept': 'application/json',
            'Content-Type': 'application/x-www-form-urlencoded'
        }

        auth_data = {
            'grant_type': 'password',
            'username': self.username,
            'password': self.password,
            'scope': '',
            'client_id': 'string',
            'client_secret': ''
        }

        try:
            response = requests.post(f'{self.base_url}/token', data=auth_data, **self.connection_args)
        except requests.RequestException:
            return None

        if response.status_code == 200:
            try:
                self.token = response.json().get('access_token')
            except ValueError:
                return None
            self.token_expires_at = self.get_token_expiry(self.token)
            return self.token

        return None

    @staticmethod
    def get_token_expiry(token):
        """
        The /token response has no expires_in, so read 'exp' from the JWT payload.
        Returns the timestamp to renew the token at, or None if it cannot be read.
        """
        try:
            jwt_payload = json.loads(base64.urlsafe_b64decode(token.split('.')[1] + '=='))
            return jwt_payload['exp'] - TOKEN_EXPIRY_MARGIN
        except (AttributeError, IndexError, KeyError, ValueError):
            return None

    def get_loadbalancer(self, token, params):
        """
        GET /loadbalancer with token renewal.
        Renews the token when it is about to expire and retries once on 401/403.
        Returns the 'data' list or None.
        """
        if self.token is None:
            self.token = token
            self.token_expires_at = self.get_token_expiry(token)

        if self.token_expires_at and time.time() >= self.token_expires_at:
            if not self.get_token():
                return None

        for attempt in range(2):
            self.connection_args['headers'] = {
                **self.headers,
                'Authorization': f'Bearer {self.token}'
            }

            try:
                response = requests.get(f'{self.base_url}/loadbalancer', params=params, **self.connection_args)
            except requests.RequestException:
                return None

            if response.status_code == 200:
                try:
                    return response.json().get('data') or []
                except ValueError:
                    return None

            if response.status_code in (401, 403) and attempt == 0:
                if not self.get_token():
                    return None
                continue

            return None

        return None

    def get_vs_auid_and_status(self, token, vs_name):

        params = {
            'page': 0,
            'limit': 1,
            'search_string': vs_name,
            'techno': 'all'
        }

        response = self.get_loadbalancer(token, params)
        if response:
            data = response[0]
            auid = None
            for admin in data.get('administrative') or []:
                auid = admin.get('auid') or admin.get('APPLICATION_NAME_VALUE')
                if auid:
                    break

            return {
                'application_auid': auid,
                'pool_servers_status': data['pool'][0].get('state') if data.get('pool') else None,
                'vs_status': data.get('enabled'),
            }

        return None

    def get_data_to_enrich_f5_details(self, token, vs_name):

        params = {
            'search_string': vs_name,
            'page': 0,
            'limit': 30,
            'techno': 'All',
        }

        response = self.get_loadbalancer(token, params)
        if response:
            data = response[0]
            auid = None
            for admin in data.get('administrative') or []:
                auid = admin.get('auid') or admin.get('APPLICATION_NAME_VALUE')
                if auid:
                    break
            frontend = data.get('frontend') or {}
            pools = data.get('pool') or []

            pool_servers = [
                member.get('ip') for pool in pools for member in (pool.get('members') or []) if member.get('ip')
            ]

            return {
                'vs_name': data.get('name'),
                'vs_ip': frontend.get('ip'),
                'vs_services': frontend.get('port') or [],
                'vs_status': data.get('enabled'),
                'pool_servers_status': pools[0].get('state') if pools else None,
                'pool_servers': pool_servers,
                'application_auid': auid,
            }

        return None
