import logging
from typing import Annotated, cast

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from core import errors
from core.schemas import audit, model, rbac, roles
from core.schemas.indicator import (
    ForensicArtifact,
    Indicator,
    IndicatorType,
    IndicatorTypes,
    IndicatorTypesRuntime,
    Yara,
)
from core.schemas.tag import MAX_TAGS_REQUEST

from . import context, crud, tagging

logger = logging.getLogger(__name__)


# Request schemas
class NewIndicatorRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: IndicatorTypesRuntime = Field(discriminator="type")


# A response holding one indicator. Discriminated on `type` so that only the
# matching model validates it, as the request models and list responses are.
IndicatorResponse = Annotated[IndicatorTypesRuntime, Field(discriminator="type")]


class PatchIndicatorRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicator: IndicatorTypesRuntime = Field(discriminator="type")


class IndicatorSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: dict[str, str | int | list] = {}
    type: IndicatorType | None = None
    sorting: list[tuple[str, bool]] = []
    filter_aliases: list[tuple[str, str]] = []
    count: int = 50
    page: int = 0


class IndicatorMultipleGetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    names: list[str] = []
    type: IndicatorType | None = None
    sorting: list[tuple[str, bool]] = []
    filter_aliases: list[tuple[str, str]] = []
    count: int = 50
    page: int = 0


class IndicatorSearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    indicators: list[Annotated[IndicatorTypesRuntime, Field(discriminator="type")]]
    total: int


class IndicatorTagRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ids: list[str]
    tags: Annotated[list[str], Field(max_length=MAX_TAGS_REQUEST)] = []
    strict: bool = False


class IndicatorTagResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tagged: int
    tags: dict[str, dict[str, model.YetiTagInstance]]


class YaraBundleRequest(BaseModel):
    """Request to generate a YARA bundle from a list of indicators.

    Attributes:
        ids: List of YARA IDs to include in the bundle.
        tags: List of tags to include in the bundle.
        exclude_tags: List of tags to exclude from the bundle.
        overlays: Set of overlay names to apply to the bundle. Over
    """

    model_config = ConfigDict(extra="forbid")

    ids: list[str] = []
    tags: list[str] = []
    exclude_tags: list[str] = []
    overlays: set[str] = set()


class YaraBundleResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bundle: str


# API endpoints
router = APIRouter()


@router.post("/")
@rbac.global_permission(roles.Permission.WRITE)
def new(httpreq: Request, request: NewIndicatorRequest) -> IndicatorResponse:
    """Creates a new indicator in the database."""
    request.indicator.clear_id()
    try:
        new = request.indicator.save(upsert=False)
    except errors.ObjectExistsError:
        existing = Indicator.find(
            name=request.indicator.name, type=request.indicator.type
        )
        if not existing:
            raise HTTPException(
                status_code=409,
                detail=f"Indicator {request.indicator.name} ({request.indicator.type}) already exists",
            )
        rbac.require_permission(
            httpreq.state.user, existing.extended_id, roles.Permission.WRITE
        )
        new = request.indicator.save()
        audit.log_timeline(httpreq.state.username, new, old=existing)
        return new
    except errors.ObjectCreationError as error:
        raise HTTPException(
            status_code=400, detail={"meta": error.meta, "description": str(error)}
        )

    rbac.set_acls(new, user=httpreq.state.user)
    audit.log_timeline(httpreq.state.username, new)
    return new


@router.patch("/{id}")
@rbac.permission_on_target(roles.Permission.WRITE)
def patch(
    httpreq: Request, request: PatchIndicatorRequest, id: str
) -> IndicatorResponse:
    """Modifies an indicator in the database."""
    db_indicator = Indicator.get(id)
    if not db_indicator:
        raise HTTPException(status_code=404, detail=f"Indicator {id} not found")
    if db_indicator.type != request.indicator.type:
        raise HTTPException(
            status_code=400,
            detail=f"Indicator {id} type mismatch. Provided '{request.indicator.type}'. Expected '{db_indicator.type}'",
        )

    if db_indicator.type == IndicatorType.forensicartifact:
        if db_indicator.pattern != request.indicator.pattern:
            parsed = ForensicArtifact.parse_yaml_string(request.indicator.pattern)
            if not parsed:
                raise HTTPException(
                    status_code=400, detail="No ForensicArtifact found in YAML"
                )
            artifact = parsed[0]
            if artifact.name != db_indicator.name:
                collision = Indicator.find(
                    name=artifact.name, type=IndicatorType.forensicartifact
                )
                if collision and collision.id != db_indicator.id:
                    raise HTTPException(
                        status_code=409,
                        detail=f"Indicator {artifact.name} (forensicartifact) already exists",
                    )
            db_indicator.get_tags()
            updated_artifact = db_indicator.model_copy(
                update=artifact.model_dump(
                    exclude={
                        "id",
                        "created",
                        "modified",
                        "tags",
                        "context",
                        "acls",
                        "root_type",
                    }
                )
            )
            try:
                new = cast("IndicatorTypes", updated_artifact.save())
            except errors.ObjectExistsError:
                raise HTTPException(
                    status_code=409,
                    detail=f"Indicator {updated_artifact.name} (forensicartifact) already exists",
                )
            audit.log_timeline(httpreq.state.username, new, old=db_indicator)
            new.get_acls()
            return new

    db_indicator.get_tags()
    update_data = request.indicator.model_dump(
        exclude_unset=True, exclude={"id", "acls", "root_type"}
    )
    updated_indicator = db_indicator.model_copy(update=update_data)
    try:
        new = cast("IndicatorTypes", updated_indicator.save())
    except errors.ObjectExistsError:
        raise HTTPException(
            status_code=409,
            detail=f"Indicator {updated_indicator.name} ({updated_indicator.type}) already exists",
        )

    if new.type == IndicatorType.forensicartifact:
        new.update_yaml()
        new = new.save()

    audit.log_timeline(httpreq.state.username, new, old=db_indicator)
    new.get_acls()
    return new


@router.post("/{id}/context")
@rbac.permission_on_target(roles.Permission.WRITE)
def add_context(
    httpreq: Request, id: str, request: context.AddContextRequest
) -> IndicatorResponse:
    """Adds context to an indicator."""
    return context.add_context(Indicator, httpreq, id, request)


@router.put("/{id}/context")
@rbac.permission_on_target(roles.Permission.WRITE)
def replace_context(
    httpreq: Request, id: str, request: context.ReplaceContextRequest
) -> IndicatorResponse:
    """Replaces context in an indicator."""
    return context.replace_context(Indicator, httpreq, id, request)


@router.post("/{id}/context/delete")
@rbac.permission_on_target(roles.Permission.WRITE)
def delete_context(
    httpreq: Request, id, request: context.DeleteContextRequest
) -> IndicatorResponse:
    """Removes context to an indicator."""
    return context.delete_context(Indicator, httpreq, id, request)


@router.get("/")
def get(
    httpreq: Request,
    name: str,
    type: IndicatorType | None = None,
) -> IndicatorResponse:
    """Gets an indicator by name."""
    params = {"name": name}
    if type:
        params["type"] = type
    return crud.get_by_lookup(
        Indicator,
        httpreq,
        params,
        f"Indicator {name} not found (type: {type or 'any'})",
    )


@router.get("/{id}")
@rbac.permission_on_target(roles.Permission.READ)
def details(httpreq: Request, id: str) -> IndicatorResponse:
    """Returns details about an indicator."""
    return crud.get_details(Indicator, id, "indicator not found")


@router.delete("/{id}")
@rbac.permission_on_target(roles.Permission.DELETE)
def delete(httpreq: Request, id: str) -> None:
    """Deletes an indicator."""
    crud.delete_object(Indicator, httpreq, id, f"Indicator ID {id} not found")


@router.post("/search")
def search(
    httpreq: Request, request: IndicatorSearchRequest
) -> IndicatorSearchResponse:
    """Searches for indicators."""
    indicators, total = crud.search_objects(
        Indicator,
        httpreq,
        request.query,
        request.type,
        request.sorting,
        request.count,
        request.page,
        aliases=request.filter_aliases,
        links_count=True,
    )
    return IndicatorSearchResponse(indicators=indicators, total=total)


@router.post("/get/multiple")
def get_multiple(
    httpreq: Request, request: IndicatorMultipleGetRequest
) -> IndicatorSearchResponse:
    """Gets multiple indicators by name."""
    indicators, total = crud.search_objects(
        Indicator,
        httpreq,
        {"name__in": request.names},
        request.type,
        request.sorting,
        request.count,
        request.page,
        aliases=request.filter_aliases,
        links_count=True,
    )
    return IndicatorSearchResponse(indicators=indicators, total=total)


@router.post("/tag")
@rbac.permission_on_ids(roles.Permission.WRITE)
def tag(httpreq: Request, request: IndicatorTagRequest) -> IndicatorTagResponse:
    """Tags entities."""
    tagged, tags = tagging.tag_objects(
        Indicator,
        httpreq,
        request.ids,
        request.tags,
        request.strict,
        not_found_status_code=404,
        not_found_detail=(
            lambda iid: f"Tagging request contained an unknown indicator: ID:{iid}"
        ),
    )
    return IndicatorTagResponse(tagged=tagged, tags=tags)


@router.post("/yara/bundle")
@rbac.permission_on_ids(roles.Permission.READ)
def get_yara_bundle(httpreq: Request, request: YaraBundleRequest) -> YaraBundleResponse:
    """Generates a YARA bundle from a list of indicators."""
    yaras = []

    seen_ids = set()

    for yara_id in request.ids:
        db_yara = Yara.get(yara_id)
        if not db_yara:
            raise HTTPException(
                status_code=404,
                detail=f"YARA bundle request contained an unknown Yara: ID:{yara_id}",
            )
        if any(tag.name in request.exclude_tags for tag in db_yara.tags):
            continue
        yaras.append(db_yara)
        seen_ids.add(db_yara.id)

    if request.tags:
        yara_from_tags, _ = Indicator.filter(
            query_args={"type": "yara", "tags": request.tags},
            user=httpreq.state.user,
        )

        for yara in yara_from_tags:
            if yara.id in seen_ids:
                continue
            if any(tag.name in request.exclude_tags for tag in yara.tags):
                continue
            yaras.append(yara)

    try:
        bundle = Yara.generate_yara_bundle(
            rules=cast("list[Yara]", yaras), user=httpreq.state.user
        )
    except PermissionError as error:
        raise HTTPException(status_code=403, detail=str(error))

    if request.overlays:
        yara_map = {}
        for yara in yaras:
            yara_map[yara.name] = yara

        bundle = Yara.render_with_overlays(bundle, yara_map, request.overlays)

    return YaraBundleResponse(bundle=bundle)
