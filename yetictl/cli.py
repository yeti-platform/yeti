import json
import logging
import sys
import traceback

import click

from core.schemas import rbac
from core.schemas.task import Task, TaskParams, TaskType
from core.schemas.user import User, UserSensitive
from core.taskmanager import TaskManager
from core.taskscheduler import get_plugins_list


@click.group()
def cli():
    pass


@cli.command()
def list_users():
    users = User.list()
    for user in users:
        click.echo(f"Username: {user.username} | Admin: {user.admin}")


@cli.command()
@click.argument("username")
@click.argument("password")
@click.option("--admin", is_flag=True, default=False)
def create_user(username: str, password: str, admin: bool = False) -> None:
    """Creates a new user in the system."""
    user = UserSensitive.find(username=username)
    if user:
        raise RuntimeError(f"User with username {username} already exists")
    user = UserSensitive(username=username, admin=admin)
    user.set_password(password)
    # save() returns the stored object; linking the groups needs its id.
    user = user.save(upsert=False)
    rbac.assign_default_groups(user)
    token = user.create_api_key("default")
    click.echo(f"User {username} succesfully created! API key: {username}:{token}")


@cli.command()
@click.argument("username")
def toggle_user(username: str):
    user = UserSensitive.find(username=username)
    if not user:
        raise RuntimeError(f"User with username {username} does not exist")
    updated = user.update_fields({"enabled": not user.enabled})
    assert updated is not None
    click.echo(
        f"User {username} succesfully {'enabled' if updated.enabled else 'disabled'}"
    )


@cli.command()
@click.argument("username")
def toggle_admin(username: str):
    user = UserSensitive.find(username=username)
    if not user:
        raise RuntimeError(f"User with username {username} does not exist")
    new_admin = not user.admin
    if not new_admin:
        user.admin = False
        rbac.assign_default_groups(user)
        updated = user.update_fields({"admin": False})
    else:
        updated = user.update_fields({"admin": True})
        if updated:
            rbac.assign_default_groups(updated)
    assert updated is not None
    click.echo(
        f"User {username} succesfully {'promoted to admin' if updated.admin else 'demoted from admin'}"
    )


@cli.command()
@click.argument("username")
def delete_user(username: str) -> None:
    """Deletes a user from the system."""
    user = UserSensitive.find(username=username)
    if not user:
        raise RuntimeError(f"User with username {username} does not exist")
    user.delete()
    click.echo(f"User {username} succesfully deleted")


@cli.command()
@click.argument("username")
@click.argument("new_password")
def reset_password(username: str, new_password: str) -> None:
    """Resets a user's password."""
    user = UserSensitive.find(username=username)
    if not user:
        raise RuntimeError(f"User with username {username} could not be found")
    user.update_password(new_password)
    click.echo(f"Password for {username} succesfully reset.")


@cli.command()
def list_task_types() -> None:
    """Lists all task types."""
    for task_type in TaskType:
        click.echo(f"{task_type}")


@cli.command()
@click.argument("task_type", required=False)
def list_tasks(task_type="") -> None:
    """Lists all tasks of a certain type."""
    # Load all tasks. Take into account new tasks that have not been registered
    get_plugins_list()
    tasks = list()
    for task in Task.list():
        if task_type and task.type != task_type:
            continue
        tasks.append(task)
    for task in sorted(tasks, key=lambda x: x.name):
        click.echo(f"{task.name}")


@cli.command()
@click.argument("task_name")
@click.argument("task_params", required=False)
def run_task(task_name: str, task_params: str | None = None) -> None:
    """Runs a task."""
    # Load all tasks. Take into account new tasks that have not been registered
    logging.getLogger().setLevel(logging.INFO)
    get_plugins_list()
    task = TaskManager.load_task(task_name)
    if not task:
        click.echo("Task {task_name} not found.")
    parsed_params: TaskParams | None = None
    if task_params:
        try:
            parsed_params = TaskParams(params=json.loads(task_params))
        except json.JSONDecodeError:
            click.echo("Could not parse task_params")
    try:
        if parsed_params:
            task.run(params=parsed_params.params)
        else:
            task.run()
    except Exception as error:  # pylint: disable=broad-except
        # We want to catch and report all errors
        click.echo(f"Error running task {task_name}: {error}")
        click.echo(traceback.format_exc())


@cli.command()
@click.argument("stop_at", required=False)
def migrate_arangodb(stop_at: int | None = None) -> None:
    """Runs the database migrations."""
    from core.migrations.arangodb import ArangoMigrationManager

    migration_manager = ArangoMigrationManager()
    migration_manager.migrate_to_latest(stop_at=stop_at)


if __name__ == "__main__":
    cli()
