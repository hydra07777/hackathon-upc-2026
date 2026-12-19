"""Clients, comptes et transactions de la banque fictive."""

from fastapi import APIRouter, Depends, HTTPException, Path

from app.db import (
    DomainError,
    apply_transaction,
    get_account,
    get_client_detail,
    list_clients,
    list_transactions,
)
from app.models import (
    AccountOut,
    ClientDetailOut,
    ClientOut,
    TransactionCreate,
    TransactionCreatedOut,
    TransactionOut,
)
from app.security import require_user

router = APIRouter(
    prefix="/api",
    tags=["bank"],
    dependencies=[Depends(require_user)],
)


def _translate(exc: DomainError) -> HTTPException:
    return HTTPException(
        status_code=exc.status_code,
        detail={"error": exc.message, "code": exc.code},
    )


@router.get("/clients", response_model=list[ClientOut])
def read_clients() -> list[dict]:
    return list_clients()


@router.get("/clients/{client_id}", response_model=ClientDetailOut)
def read_client(client_id: int = Path(..., ge=1)) -> dict:
    detail = get_client_detail(client_id)
    if detail is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "Client introuvable.", "code": "CLIENT_NOT_FOUND"},
        )
    return detail


@router.get("/accounts/{account_id}", response_model=AccountOut)
def read_account(account_id: int = Path(..., ge=1)) -> dict:
    account = get_account(account_id)
    if account is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "Compte introuvable.", "code": "ACCOUNT_NOT_FOUND"},
        )
    return account


@router.get("/accounts/{account_id}/transactions", response_model=list[TransactionOut])
def read_transactions(account_id: int = Path(..., ge=1)) -> list[dict]:
    history = list_transactions(account_id)
    if history is None:
        raise HTTPException(
            status_code=404,
            detail={"error": "Compte introuvable.", "code": "ACCOUNT_NOT_FOUND"},
        )
    return history


@router.post("/transactions", response_model=TransactionCreatedOut, status_code=201)
def create_transaction(payload: TransactionCreate) -> dict:
    try:
        return apply_transaction(
            account_id=payload.account_id,
            tx_type=payload.type,
            amount_cents=payload.amount_cents,
            to_account_id=payload.to_account_id,
        )
    except DomainError as exc:
        raise _translate(exc) from exc
