"""Schémas Pydantic des échanges JSON du jalon 1."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class HealthOut(BaseModel):
    status: str
    app_version: str
    timestamp: str


class AccountOut(BaseModel):
    id: int
    client_id: int
    account_number: str
    balance_cents: int
    currency: str
    status: str


class ClientOut(BaseModel):
    id: int
    first_name: str
    last_name: str
    phone: str
    created_at: str


class ClientDetailOut(ClientOut):
    accounts: list[AccountOut]


class TransactionOut(BaseModel):
    id: int
    account_id: int
    type: str
    amount_cents: int
    counterparty_account_id: int | None
    created_at: str
    status: str
    direction: str
    account_number: str
    counterparty_account_number: str | None = None


class TransactionCreatedOut(BaseModel):
    transaction: TransactionOut
    account: AccountOut
    counterparty_account: AccountOut | None = None


class TransactionCreate(BaseModel):
    """Corps de POST /api/transactions. Les montants sont des centimes."""

    model_config = ConfigDict(extra="forbid", strict=True)

    account_id: int = Field(gt=0)
    type: Literal["deposit", "withdrawal", "transfer"]
    amount_cents: int = Field(gt=0)
    to_account_id: int | None = Field(default=None, gt=0)

    @field_validator("account_id", "amount_cents", "to_account_id", mode="before")
    @classmethod
    def reject_bool(cls, value: object) -> object:
        # bool est une sous-classe de int : on la refuse explicitement.
        if isinstance(value, bool):
            raise ValueError("doit être un entier")
        return value

    @model_validator(mode="after")
    def check_transfer_target(self) -> "TransactionCreate":
        if self.type == "transfer":
            if self.to_account_id is None:
                raise ValueError("to_account_id est obligatoire pour un virement")
            if self.to_account_id == self.account_id:
                raise ValueError("le virement vers le même compte est interdit")
        elif self.to_account_id is not None:
            raise ValueError("to_account_id n'est autorisé que pour un virement")
        return self
