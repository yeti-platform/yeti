import datetime

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from core import errors
from core.schemas import rbac, roles
from core.schemas.tag import DEFAULT_EXPIRATION, Tag


# Request schemas
class NewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str | None = None
    default_expiration: datetime.timedelta = DEFAULT_EXPIRATION
    produces: list[str] = []
    replaces: list[str] = []


class UpdateRequest(NewRequest):
    model_config = ConfigDict(extra="forbid")

    pass


class TagSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    produces: list[str] = []
    replaces: list[str] = []
    count: int
    page: int


class TagMultipleGetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    names: list[str] = []
    count: int
    page: int


class TagSearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tags: list[Tag]
    total: int


class MergeTagRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    merge: list[str]
    merge_into: str
    permanent: bool = False


class MergeTagResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    merged: int
    into: Tag


# API endpoints
router = APIRouter()


@router.post("/")
@rbac.global_permission(roles.Permission.WRITE)
def new(httpreq: Request, request: NewRequest) -> Tag:
    """Creates a new tag in the database."""
    tag = Tag(
        name=request.name,
        description=request.description,
        default_expiration=request.default_expiration,
        created=datetime.datetime.now(datetime.timezone.utc),
        produces=request.produces,
        replaces=request.replaces,
    )
    try:
        new = tag.save(upsert=False)
    except errors.ObjectExistsError:
        raise HTTPException(
            status_code=409, detail=f"Tag '{request.name}' already exists"
        )
    return new


@router.get("/{tag_id}")
@rbac.global_permission(roles.Permission.READ)
def details(httpreq: Request, tag_id: str) -> Tag:
    """Returns details about a Tag."""
    tag = Tag.get(tag_id)
    if not tag:
        raise HTTPException(status_code=404, detail=f"Tag {tag_id} not found")
    return tag


@router.put("/{tag_id}")
@rbac.global_permission(roles.Permission.WRITE)
def update(httpreq: Request, tag_id: str, request: UpdateRequest) -> Tag:
    """Updates a Tag."""
    tag = Tag.get(tag_id)
    if not tag:
        raise HTTPException(status_code=404, detail="Item not found")

    tag.name = request.name
    tag.description = request.description
    tag.produces = request.produces
    tag.replaces = request.replaces
    tag.default_expiration = request.default_expiration
    try:
        tag = tag.save()
    except errors.ObjectExistsError:
        raise HTTPException(
            status_code=409, detail=f"Tag '{request.name}' already exists"
        )
    return tag


@router.post("/search")
@rbac.global_permission(roles.Permission.READ)
def search(httpreq: Request, request: TagSearchRequest) -> TagSearchResponse:
    """Searches for Tags."""
    request_args = request.model_dump(exclude_unset=True)
    count = request_args.pop("count")
    page = request_args.pop("page")
    tags, total = Tag.filter(request_args, offset=page * count, count=count)
    return TagSearchResponse(tags=tags, total=total)


@router.post("/get/multiple")
@rbac.global_permission(roles.Permission.READ)
def get_multiple(httpreq: Request, request: TagMultipleGetRequest) -> TagSearchResponse:
    """Gets multiple Tags by name."""
    request_args = {"name__in": request.names}
    count = request.count
    page = request.page
    tags, total = Tag.filter(request_args, offset=page * count, count=count)
    return TagSearchResponse(tags=tags, total=total)


@router.delete("/{tag_id}")
@rbac.global_permission(roles.Permission.DELETE)
def delete(httpreq: Request, tag_id: str) -> None:
    """Deletes a Tag."""
    tag = Tag.get(tag_id)
    if not tag:
        raise HTTPException(status_code=404, detail=f"Tag ID {tag_id} not found")
    tag.delete()


@router.post("/merge")
@rbac.global_permission(roles.Permission.DELETE)
def merge(httpreq: Request, request: MergeTagRequest) -> MergeTagResult:
    target_tag = Tag.find(name=request.merge_into)
    if not target_tag:
        raise HTTPException(
            status_code=404, detail=f"Tag '{request.merge_into}' not found"
        )

    if request.merge_into in request.merge:
        raise HTTPException(status_code=400, detail="Cannot merge a tag into itself")

    merged = target_tag.absorb(request.merge, request.permanent)
    return MergeTagResult(merged=merged, into=target_tag)
