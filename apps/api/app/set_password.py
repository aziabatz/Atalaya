import asyncio
import sys
from getpass import getpass

from pymongo.errors import PyMongoError

from app.auth import MAXIMUM_PASSWORD_LENGTH, MINIMUM_PASSWORD_LENGTH, save_password
from app.db import connect


def ask_password() -> str:
    if not sys.stdin.isatty():
        sys.exit("Run this command in an interactive terminal.")
    password = getpass(f"New password (at least {MINIMUM_PASSWORD_LENGTH} characters): ")
    if not MINIMUM_PASSWORD_LENGTH <= len(password) <= MAXIMUM_PASSWORD_LENGTH:
        sys.exit(f"Use between {MINIMUM_PASSWORD_LENGTH} and {MAXIMUM_PASSWORD_LENGTH} characters.")
    if getpass("Repeat the password: ") != password:
        sys.exit("The passwords do not match.")
    return password


async def save(password: str) -> None:
    client = connect()
    try:
        await save_password(client.get_default_database(), password)
    finally:
        await client.close()


def main() -> None:
    password = ask_password()
    try:
        asyncio.run(save(password))
    except PyMongoError as error:
        sys.exit(f"The password may not have been saved. Try again: {error}")
    print("Password saved. All sessions were closed.")


if __name__ == "__main__":
    main()
