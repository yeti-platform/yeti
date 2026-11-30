from typing import Annotated, Iterable, List

import validators
from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from pydantic import BaseModel, ConfigDict, Field, field_validator

from core import errors
from core.config.config import yeti_config
from core.schemas import audit, model, observable, rbac, roles, tag
from core.schemas import user as user_schema
from core.schemas.observable import Observable, ObservableType, ObservableTypesRuntime
from core.schemas.rbac import global_permission, permission_on_ids, permission_on_target

from . import context, crud, tagging

# defaults to 10MiB if not defined
MAX_FILE_UPLOAD = yeti_config.get("web", "max_file_upload", 10 * 1024 * 1024)


# A response holding one observable. Discriminated on `type` so that only the
# matching model validates it, as the request models and list responses are.
ObservableResponse = Annotated[ObservableTypesRuntime, Field(discriminator="type")]


class TagRequestMixin(BaseModel):
    tags: Annotated[list[str], Field(max_length=tag.MAX_TAGS_REQUEST)] = []

    @field_validator("tags")
    @classmethod
    def validate_tags(cls, value) -> list[str]:
        for tag_name in value:
            if tag_name is None or not tag_name.strip():
                raise ValueError("Tags cannot be empty")
            if len(tag_name) > tag.MAX_TAG_LENGTH:
                raise ValueError(
                    f"Tag {tag_name} exceeds max length ({tag.MAX_TAG_LENGTH})"
                )
        return value


# Request schemas
class NewObservableRequest(TagRequestMixin):
    model_config = ConfigDict(extra="forbid")

    value: str
    type: ObservableType


class NewExtendedObservableRequest(TagRequestMixin):
    model_config = ConfigDict(extra="forbid")

    observable: ObservableTypesRuntime = Field(discriminator="type")


class PatchObservableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observable: ObservableTypesRuntime = Field(discriminator="type")


class NewBulkObservableAddRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observables: list[NewObservableRequest]


class BulkObservableAddResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    added: list[Annotated[ObservableTypesRuntime, Field(discriminator="type")]] = []
    failed: list[str] = []


class ImportTextRequest(TagRequestMixin):
    model_config = ConfigDict(extra="forbid")

    text: str


AddTextRequest = ImportTextRequest


class ImportUrlRequest(TagRequestMixin):
    model_config = ConfigDict(extra="forbid")

    url: str


class ObservableSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: dict[str, str | int | list] = {}
    type: ObservableType | None = None
    sorting: list[tuple[str, bool]] = []
    count: int = 50
    page: int = 0


class ObservableSearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observables: list[Annotated[ObservableTypesRuntime, Field(discriminator="type")]]
    total: int


class ObservableTagRequest(TagRequestMixin):
    model_config = ConfigDict(extra="forbid")

    ids: list[str]
    strict: bool = False


class ObservableTagResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tagged: int
    tags: dict[str, dict[str, model.YetiTagInstance]]


# API endpoints
router = APIRouter()


@router.post("/")
@global_permission(roles.Permission.WRITE)
def new(httpreq: Request, request: NewObservableRequest) -> ObservableResponse:
    """Creates a new observable in the database.

    Raises:
        HTTPException(400) if observable already exists.
    """
    try:
        obs = observable.create(value=request.value, type=request.type)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    try:
        new = obs.save(upsert=False)
    except errors.ObjectExistsError:
        raise HTTPException(
            status_code=400,
            detail=f"Observable with value {obs.value} already exists",
        )
    except Exception:
        raise HTTPException(
            status_code=400,
            detail="Failed to add observable",
        )

    if request.tags:
        new.tag(request.tags)
    audit.log_timeline(httpreq.state.username, new)
    rbac.set_acls(new, user=httpreq.state.user)
    return new


@router.post("/extended")
@global_permission(roles.Permission.WRITE)
def new_extended(
    httpreq: Request, request: NewExtendedObservableRequest
) -> ObservableResponse:
    """Creates a new observable in the database with extended properties.

    Raises:
        HTTPException(400) if observable already exists.
    """
    try:
        obs = observable.create(
            **request.observable.model_dump(exclude={"id", "tags", "acls", "root_type"})
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    try:
        new = obs.save(upsert=False)
    except errors.ObjectExistsError:
        raise HTTPException(
            status_code=400,
            detail=f"Observable with value {obs.value} already exists",
        )
    except Exception:
        raise HTTPException(
            status_code=400,
            detail="Failed to add observable",
        )

    if request.tags:
        new.tag(request.tags)
    audit.log_timeline(httpreq.state.username, new)
    rbac.set_acls(new, user=httpreq.state.user)
    return new


@router.patch("/{id}")
@permission_on_target(roles.Permission.WRITE)
def patch(httpreq: Request, request: PatchObservableRequest, id) -> ObservableResponse:
    """Modifies observable in the database."""
    db_observable = Observable.get(id)
    if not db_observable:
        raise HTTPException(status_code=404, detail=f"Observable {id} not found")
    if db_observable.type != request.observable.type:
        raise HTTPException(
            status_code=400,
            detail=f"Observable {id} type mismatch. Provided '{request.observable.type}'. Expected '{db_observable.type}'",
        )
    db_observable.get_tags()
    update_data = request.observable.model_dump(
        exclude_unset=True, exclude={"id", "acls", "root_type"}
    )
    updated_observable = db_observable.model_copy(update=update_data)
    try:
        new = updated_observable.save()
    except errors.ObjectExistsError:
        raise HTTPException(
            status_code=409,
            detail=f"Observable with value {updated_observable.value} already exists",
        )
    new.get_acls()
    audit.log_timeline(httpreq.state.username, new, old=db_observable)
    return new


def save_for_user(
    obs: Observable,
    user: user_schema.User,
    tags: list[str],
    action: str = "create",
) -> Observable | None:
    """Inserts a new observable with ACLs, or tags an existing one only if the
    caller has WRITE on it. Returns None when an existing observable is not
    writable by the caller."""
    try:
        saved = obs.save(upsert=False)
    except errors.ObjectExistsError:
        existing = observable.find(value=obs.value, type=obs.type)
        if not existing:
            return None
        if (
            rbac.RBAC_ENABLED
            and not user.admin
            and not user.has_permissions(existing.extended_id, roles.Permission.WRITE)
        ):
            return None
        if tags:
            existing.tag(tags)
        return existing
    if tags:
        saved.tag(tags)
    audit.log_timeline(user.username, saved, action=action)
    rbac.set_acls(saved, user=user)
    return saved


@router.post("/bulk")
@global_permission(roles.Permission.WRITE)
def bulk_add(
    httpreq: Request, request: NewBulkObservableAddRequest
) -> BulkObservableAddResponse:
    """Bulk-creates new observables in the database."""
    response = BulkObservableAddResponse()
    for new_observable in request.observables:
        try:
            obs = observable.create(
                type=new_observable.type,
                value=new_observable.value,
            )
            observable_obj = save_for_user(obs, httpreq.state.user, new_observable.tags)
        except (ValueError, RuntimeError):
            response.failed.append(new_observable.value)
            continue
        if observable_obj is None:
            response.failed.append(new_observable.value)
            continue
        response.added.append(observable_obj)
    if not response.added:
        raise HTTPException(
            status_code=400,
            detail="Failed to add any observables.",
        )
    return response


@router.get("/")
def get(
    httpreq: Request,
    value: str,
    type: ObservableType | None = None,
) -> ObservableResponse:
    """Gets an observable by value."""
    params = {"value": value}
    if type:
        params["type"] = type
    return crud.get_by_lookup(
        Observable,
        httpreq,
        params,
        f"Observable {value} not found (type: {type or 'any'})",
    )


@router.get("/{id}")
@permission_on_target(roles.Permission.READ)
def details(httpreq: Request, id: str) -> ObservableResponse:
    """Returns details about an observable."""
    return crud.get_details(Observable, id, "Observable not found")


@router.post("/{id}/context")
@permission_on_target(roles.Permission.WRITE)
def add_context(
    httpreq: Request, id: str, request: context.AddContextRequest
) -> ObservableResponse:
    """Adds context to an observable."""
    return context.add_context(Observable, httpreq, id, request)


@router.put("/{id}/context")
@permission_on_target(roles.Permission.WRITE)
def replace_context(
    httpreq: Request, id: str, request: context.ReplaceContextRequest
) -> ObservableResponse:
    """Replaces context in an observable."""
    return context.replace_context(Observable, httpreq, id, request)


@router.post("/{id}/context/delete")
@permission_on_target(roles.Permission.WRITE)
def delete_context(
    httpreq: Request, id, request: context.DeleteContextRequest
) -> ObservableResponse:
    """Removes context to an observable."""
    return context.delete_context(Observable, httpreq, id, request)


@router.post("/search")
def search(
    httpreq: Request, request: ObservableSearchRequest
) -> ObservableSearchResponse:
    """Searches for observables."""
    observables, total = crud.search_objects(
        Observable,
        httpreq,
        request.query,
        request.type,
        request.sorting,
        request.count,
        request.page,
    )
    return ObservableSearchResponse(observables=observables, total=total)


@router.post("/add_text", deprecated=True)
@global_permission(roles.Permission.WRITE)
def add_text(httpreq: Request, request: AddTextRequest) -> ObservableResponse:
    """Adds and returns an observable for a given string, attempting to guess
    its type."""
    try:
        obs = observable.create(value=request.text)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    saved = save_for_user(obs, httpreq.state.user, request.tags)
    if saved is None:
        raise HTTPException(
            status_code=403,
            detail="Forbidden: missing privileges WRITE on existing observable",
        )
    return saved


@router.post("/import/text")
@global_permission(roles.Permission.WRITE)
def import_from_text(
    httpreq: Request, request: ImportTextRequest
) -> BulkObservableAddResponse:
    """Adds and returns an observable for a given string, attempting to guess
    its type."""
    try:
        observables, unknown = observable.create_from_text(text=request.text)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    added = []
    for obs in observables:
        saved = save_for_user(
            obs, httpreq.state.user, request.tags, action="import-text"
        )
        if saved is None:
            unknown.append(obs.value)
        else:
            added.append(saved)
    return BulkObservableAddResponse(added=added, failed=unknown)


@router.post("/import/url")
@global_permission(roles.Permission.WRITE)
def import_from_url(
    httpreq: Request, request: ImportUrlRequest
) -> BulkObservableAddResponse:
    """Adds and returns observables from a given url, attempting to guess
    their types."""
    if not validators.url(request.url):
        raise HTTPException(status_code=400, detail="Invalid URL")
    try:
        observables, unknown = observable.create_from_url(url=request.url)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    added = []
    for obs in observables:
        saved = save_for_user(
            obs, httpreq.state.user, request.tags, action="import-url"
        )
        if saved is None:
            unknown.append(obs.value)
        else:
            added.append(saved)
    return BulkObservableAddResponse(added=added, failed=unknown)


@router.post("/import/file")
@global_permission(roles.Permission.WRITE)
def import_from_file(
    httpreq: Request,
    file: Annotated[UploadFile, File()],
    tags: Annotated[list[str], Form()],
) -> BulkObservableAddResponse:
    """Adds and returns observables from a given url, attempting to guess
    their types."""
    if file.size > MAX_FILE_UPLOAD:
        raise HTTPException(status_code=400, detail="File too large")
    try:
        # we can't use request.file object because it's not async
        observables, unknown = observable.create_from_file(file=file.file)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    added = []
    for obs in observables:
        saved = save_for_user(obs, httpreq.state.user, tags, action="import-file")
        if saved is None:
            unknown.append(obs.value)
        else:
            added.append(saved)
    return BulkObservableAddResponse(added=added, failed=unknown)


@router.post("/tag")
@permission_on_ids(roles.Permission.WRITE)
def tag_observable(
    httpreq: Request, request: ObservableTagRequest
) -> ObservableTagResponse:
    """Tags a set of observables, individually or in bulk."""
    tagged, tags = tagging.tag_objects(
        Observable,
        httpreq,
        request.ids,
        request.tags,
        request.strict,
        not_found_status_code=400,
        not_found_detail=(
            lambda oid: f"Tagging request contained an unknown observable: ID:{oid}"
        ),
    )
    return ObservableTagResponse(tagged=tagged, tags=tags)


@router.delete("/{id}")
@permission_on_target(roles.Permission.DELETE)
def delete(httpreq: Request, id: str) -> None:
    """Deletes an observable."""
    crud.delete_object(Observable, httpreq, id, "Observable not found")
