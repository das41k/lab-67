from pydantic import BaseModel


class OAuthServerMetadata(BaseModel):
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    response_types_supported: list[str]
    grant_types_supported: list[str]
    token_endpoint_auth_methods_supported: list[str]
    code_challenge_methods_supported: list[str]
    scopes_supported: list[str]


class OidcConfiguration(OAuthServerMetadata):
    userinfo_endpoint: str
    subject_types_supported: list[str]
    id_token_signing_alg_values_supported: list[str]
    claims_supported: list[str]


class JwksResponse(BaseModel):
    keys: list[dict]


class UserInfoResponse(BaseModel):
    sub: str
    name: str
    preferred_username: str
    email: str
    roles: list[str]
