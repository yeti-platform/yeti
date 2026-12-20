import datetime
from enum import Enum

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from core import errors
from core.schemas import rbac, roles
from core.schemas.user import RegisteredApiKey, User, UserSensitive
from core.web.apiv2.auth import (
    GetCurrentUserWithPermissions,
    reject_api_key_auth,
)


class SearchUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str
    count: int = 50
    page: int = 0


class UserDetailsResponse(BaseModel):
    user: User
    groups: list[rbac.Group]


class SearchUserResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    users: list[User]
    total: int


class ToggleableField(str, Enum):
    enabled = "enabled"
    admin = "admin"


class ToggleUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str
    field: ToggleableField


class PatchRoleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str
    role: roles.Role


class NewApiKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str
    name: str
    scopes: list[str] = []
    expiration: datetime.timedelta | None = None


class NewAPIKeyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    token: str
    api_keys: dict[str, RegisteredApiKey]


class DeleteApiKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str
    name: str


class DeleteApiKeyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api_keys: dict[str, RegisteredApiKey]


class ToggleApiKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str
    name: str


class ResetPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str
    new_password: str


class NewUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str
    password: str
    admin: bool


class UpdateUserRoleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: str


# API endpoints
router = APIRouter()


@router.get("/{user_id}")
def get(httpreq: Request, user_id: str) -> UserDetailsResponse:
    """Gets a user by ID."""
    if httpreq.state.user.id != user_id and not httpreq.state.user.admin:
        raise HTTPException(
            status_code=403, detail="cannot view details for other users"
        )
    user = UserSensitive.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail=f"user {user_id} not found")

    groups = user.get_groups()
    return UserDetailsResponse(user=user, groups=groups)


@router.post("/search")
def search(request: SearchUserRequest) -> SearchUserResponse:
    """Searches for users."""
    request_args = request.model_dump(exclude={"count", "page"})
    users, total = UserSensitive.filter(
        request_args, offset=request.page, count=request.count
    )
    return SearchUserResponse(users=users, total=total)


@router.post("/toggle")
def toggle(
    request: ToggleUserRequest,
    current_user: User = Depends(
        GetCurrentUserWithPermissions(admin=True, interactive_only=True)
    ),
) -> User:
    """Toggles a user's enabled or admin state."""
    if current_user.id == request.user_id:
        raise HTTPException(
            status_code=400, detail=f"cannot toggle own user ({current_user.username})"
        )

    user = UserSensitive.get(request.user_id)
    if not user:
        raise HTTPException(status_code=404, detail="user {user_id} not found")
    if request.field == ToggleableField.admin:
        new_admin = not user.admin
        if not new_admin:
            # Drop default admin group access before clearing the flag so a
            # partial failure cannot leave a non-admin owning system groups.
            user.admin = False
            rbac.assign_default_groups(user)
            saved = user.update_fields({"admin": False})
        else:
            saved = user.update_fields({"admin": True})
            if saved:
                rbac.assign_default_groups(saved)
    else:
        saved = user.update_fields({"enabled": not user.enabled})
    if not saved:
        raise HTTPException(status_code=404, detail="user {user_id} not found")
    return saved


@router.patch("/role")
def update_user_role(
    request: PatchRoleRequest,
    current_user: User = Depends(
        GetCurrentUserWithPermissions(admin=True, interactive_only=True)
    ),
) -> User:
    """Updates a user's profile - only the role for now."""
    user = UserSensitive.get(request.user_id)
    if not user:
        raise HTTPException(status_code=404, detail=f"user {request.user_id} not found")
    saved = user.update_fields({"global_role": int(request.role)})
    if not saved:
        raise HTTPException(status_code=404, detail=f"user {request.user_id} not found")
    return saved


@router.post("/new-api-key")
def new_api_key(
    request: NewApiKeyRequest,
    current_user: UserSensitive = Depends(reject_api_key_auth),
) -> NewAPIKeyResponse:
    if not current_user.admin and current_user.id != request.user_id:
        raise HTTPException(
            status_code=401, detail="cannot create API keys for other users"
        )

    user = UserSensitive.get(request.user_id)
    if not user:
        raise HTTPException(status_code=404, detail="user {user_id} not found")

    token = user.create_api_key(
        request.name, scopes=request.scopes, expiration_delta=request.expiration
    )
    return NewAPIKeyResponse(
        name=request.name, token=token, api_keys=user.api_keys or {}
    )


@router.post("/toggle-api-key")
def toggle_api_key(
    request: ToggleApiKeyRequest,
    current_user: UserSensitive = Depends(reject_api_key_auth),
) -> RegisteredApiKey:
    if not current_user.admin and current_user.id != request.user_id:
        raise HTTPException(
            status_code=401, detail="cannot create API keys for other users"
        )

    user = UserSensitive.get(request.user_id)
    if not user:
        raise HTTPException(status_code=404, detail="user {user_id} not found")

    updated_key = user.toggle_api_key(request.name)
    if updated_key is None:
        raise HTTPException(
            status_code=401, detail=f"{request.name}: invalid API key name"
        )
    return updated_key


@router.post("/delete-api-key")
def reset_api_key(
    request: DeleteApiKeyRequest,
    current_user: UserSensitive = Depends(reject_api_key_auth),
) -> DeleteApiKeyResponse:
    """Resets a user's API key."""
    if not current_user.admin and current_user.id != request.user_id:
        raise HTTPException(
            status_code=401, detail="cannot delete API keys for other users"
        )

    user = UserSensitive.get(request.user_id)
    if not user:
        raise HTTPException(status_code=404, detail="user {user_id} not found")

    assert isinstance(user.api_keys, dict)
    if request.name not in user.api_keys:
        raise HTTPException(
            status_code=401, detail=f"{request.name}: invalid API key name"
        )
    user.delete_api_key(request.name)

    return DeleteApiKeyResponse(api_keys=user.api_keys or {})


@router.post("/reset-password")
def reset_password(
    request: ResetPasswordRequest,
    current_user: UserSensitive = Depends(reject_api_key_auth),
) -> User:
    """Resets a user's password."""
    # Only move forward if the current user is an admin or the target user
    if not current_user.admin and current_user.id != request.user_id:
        raise HTTPException(
            status_code=401, detail="cannot reset password for other users"
        )

    user = UserSensitive.get(request.user_id)
    if not user:
        raise HTTPException(status_code=404, detail="user {user_id} not found")

    saved = user.update_password(request.new_password)
    if not saved:
        raise HTTPException(status_code=404, detail="user {user_id} not found")
    return saved


@router.delete("/{user_id}")
def delete(
    user_id: str,
    current_user: User = Depends(
        GetCurrentUserWithPermissions(admin=True, interactive_only=True)
    ),
) -> None:
    """Deletes a user from the database."""
    user = UserSensitive.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail=f"user {user_id} not found")
    user.delete()


@router.post("/")
def create(
    request: NewUserRequest,
    current_user: User = Depends(
        GetCurrentUserWithPermissions(admin=True, interactive_only=True)
    ),
) -> User:
    """Creates a new user."""
    user = UserSensitive(username=request.username, admin=request.admin)
    user.set_password(request.password)
    try:
        user = user.save(upsert=False)
    except errors.ObjectExistsError:
        raise HTTPException(
            status_code=409, detail=f"User {request.username} already exists"
        )
    rbac.assign_default_groups(user)
    return user
