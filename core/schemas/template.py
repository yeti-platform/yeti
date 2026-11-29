import os
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Optional

import minijinja
from pydantic import BaseModel, ConfigDict, computed_field

from core.config.config import yeti_config

if TYPE_CHECKING:
    from core.schemas.observable import Observable


class Template(BaseModel):
    """A template for exporting data to an external system."""

    model_config = ConfigDict(str_strip_whitespace=True)
    _root_type: Literal["template"] = "template"
    name: str
    template: str

    def render(self, data: list["Observable"], output_file: str | None) -> None | str:
        """Renders the template with the given data to the output file."""

        environment = minijinja.Environment(templates={self.name: self.template})
        result = environment.render_template(self.name, data=data)
        if output_file:
            os.makedirs(os.path.dirname(output_file), exist_ok=True)
            with open(output_file, "w+") as fd:
                fd.write(result)
            return None
        else:
            return result

    @computed_field(return_type=Literal["template"])
    @property
    def root_type(self):
        return self._root_type

    @staticmethod
    def _resolve_path(name: str) -> Path:
        base = Path(
            yeti_config.get("system", "template_dir", "/opt/yeti/templates")
        ).resolve()
        candidate = (base / f"{name}.jinja2").resolve()
        if not candidate.is_relative_to(base):
            raise ValueError(f"Template name {name!r} escapes template directory")
        return candidate

    def save(self) -> "Template":
        directory = Path(
            yeti_config.get("system", "template_dir", "/opt/yeti/templates")
        ).resolve()
        directory.mkdir(parents=True, exist_ok=True)
        file = self._resolve_path(self.name)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(self.template)
        return self

    def delete(self) -> None:
        file = self._resolve_path(self.name)
        file.unlink()

    @classmethod
    def find(cls, name: str) -> Optional["Template"]:
        try:
            file = cls._resolve_path(name)
        except (ValueError, OSError):
            return None
        if file.is_file():
            return Template(name=name, template=file.read_text())
        return None
