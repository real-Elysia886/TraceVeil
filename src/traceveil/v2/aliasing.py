"""Ephemeral, typed and scoped aliases for a single sharing session."""

from collections.abc import Callable
import secrets

from .contracts import ContractError, FindingCategory


ALIASABLE_CATEGORIES = frozenset({
    FindingCategory.PATH_PREFIX,
    FindingCategory.FILENAME,
    FindingCategory.REQUEST_ID,
    FindingCategory.HOST,
    FindingCategory.EMAIL,
    FindingCategory.IP_ADDRESS,
    FindingCategory.USER_IDENTITY,
})
HIGH_RISK_CATEGORIES = frozenset({
    FindingCategory.CREDENTIAL,
    FindingCategory.SECRET,
    FindingCategory.AUTH_HEADER,
    FindingCategory.PRIVATE_KEY,
    FindingCategory.CONNECTION_STRING,
    FindingCategory.UNCLOSED_BLOCK,
})
_ENTROPY_BYTES = 16
_MAX_ALIAS_ATTEMPTS = 128


def _entropy(rng):
    failed = False
    value = None
    try:
        value = rng(_ENTROPY_BYTES)
    except Exception:
        failed = True
    if failed or type(value) is not bytes or len(value) != _ENTROPY_BYTES:
        raise ContractError("alias_random_source_error")
    return value


def _category(value):
    if not isinstance(value, (FindingCategory, str)):
        raise ContractError("invalid_alias_category")
    if isinstance(value, FindingCategory):
        category = value
    elif type(value) is str:
        try:
            category = FindingCategory(value)
        except ValueError:
            category = None
    else:
        category = None
    if category in HIGH_RISK_CATEGORIES:
        raise ContractError("credential_aliasing_forbidden")
    if category is None or category not in ALIASABLE_CATEGORIES:
        raise ContractError("alias_category_not_allowed")
    return category


def _typed_original(value):
    if type(value) is str and value:
        try:
            value.encode("utf-8")
        except UnicodeError:
            raise ContractError("invalid_alias_original") from None
        return ("str", value), value
    if type(value) is int:
        return ("int", value), str(value)
    raise ContractError("invalid_alias_original")


class AliasSession:
    """Bidirectional in-memory aliases, scoped to one unpredictable session.

    Input types intentionally support nonempty strings and strict integers;
    booleans, floats and composite values are rejected rather than coerced.
    rng is an optional randbytes(n)-style test seam. Its output is never
    exposed in the alias key or public representation except as random tokens.
    """

    __slots__ = ("_rng", "_nonce", "_forward", "_reverse", "_original_texts", "_categories")

    def __init__(self, *, rng: Callable[[int], bytes] | None = None):
        self._rng = secrets.token_bytes if rng is None else rng
        if not callable(self._rng):
            raise ContractError("alias_random_source_error")
        self._nonce = _entropy(self._rng)
        self._forward = {}
        self._reverse = {}
        self._original_texts = set()
        self._categories = set()

    def alias(self, category, scope, original):
        """Return a stable alias for one typed original within this scope."""
        normalized = _category(category)
        if type(scope) is not str or not scope:
            raise ContractError("invalid_alias_scope")
        try:
            scope.encode("utf-8")
        except UnicodeError:
            raise ContractError("invalid_alias_scope") from None
        typed_value, original_text = _typed_original(original)
        key = (normalized.value, scope, typed_value)
        self._original_texts.add(original_text)
        existing = self._forward.get(key)
        if existing is not None:
            return existing
        # A newly supplied original must not retrospectively equal an emitted
        # alias. Failing closed is safer than returning an inconsistent map.
        if original_text in self._reverse:
            self._original_texts.discard(original_text)
            raise ContractError("alias_original_collision")
        for _ in range(_MAX_ALIAS_ATTEMPTS):
            token = _entropy(self._rng)
            candidate = f"tv_{normalized.value}_{self._nonce.hex()}_{token.hex()}"
            if candidate in self._reverse or candidate in self._original_texts:
                continue
            self._forward[key] = candidate
            self._reverse[candidate] = key
            self._categories.add(normalized.value)
            return candidate
        self._original_texts.discard(original_text)
        raise ContractError("alias_generation_failed")

    def clear(self):
        """Erase mappings and originals, then rotate the one-shot session nonce."""
        self._forward.clear()
        self._reverse.clear()
        self._original_texts.clear()
        self._categories.clear()
        self._nonce = None
        self._nonce = _entropy(self._rng)

    def public_view(self):
        """Return metadata only: never aliases, originals, scopes or mappings."""
        return {
            "active": self._nonce is not None,
            "alias_count": len(self._forward),
            "categories": sorted(self._categories),
        }

    def __repr__(self):
        state = "active" if self._nonce is not None else "cleared"
        return f"AliasSession(state={state!r}, alias_count={len(self._forward)})"
