"""The reader with the real model: one call per document. Its answer goes through the guard like a stored one.

Two kinds of failure, told apart by their cause:
  - something that would hit every document, such as a wrong key or no connection, stops the run (`ModelStopped`).
    Nothing is stored for the document, and the next run reads it.
  - no answer in time belongs to this document: it goes to a person.
The text of an error of the provider is never passed on; the reasons are the fixed sentences below."""

from __future__ import annotations

import json
from typing import Any

from intake import prompt
from intake.answer import Outcome
from intake.documents import Document
from intake.pack import Pack
from intake.text import storable

TIMEOUT_SECONDS, MORE_TRIES, MAX_TOKENS = 60, 2, 4096
NO_ANSWER_IN_TIME = "the model gave no answer in time"
NO_CONNECTION = "there is no connection to the model provider"
UNEXPECTED = "the call of the model failed in an unexpected way"
BY_STATUS = {
    400: "the model provider refused the call, for example because a spend limit is reached",
    401: "the model provider refused the key",
    402: "the model provider reports a billing problem, for example no credit",
    403: "the key has no permission for this call",
    404: "the model provider does not know this model",
    429: "the model provider takes no more calls for now, a rate or spend limit is reached",
}


class ModelStopped(RuntimeError):
    """The next document would fail as well. The text is one of the fixed sentences."""


def _status_text(status: int) -> str:
    fallback = (
        "the model provider has a problem"
        if status >= 500
        else "the model provider refused the call"
    )
    return f"{BY_STATUS.get(status, fallback)} (status {status})"


def _timed_out_waiting(error: BaseException) -> bool:
    """The SDK has one type for every timeout, and a timeout counts as a connection error there. Only the cause
    says whether the provider was reached."""
    cause: BaseException | None = error
    seen: set[int] = set()
    while cause is not None and id(cause) not in seen:
        if type(cause).__name__ == "ReadTimeout":  # httpx or httpx2, by SDK version
            return True
        seen.add(id(cause))
        cause = cause.__cause__
    return False


def why_stopped(error: Exception) -> str | None:
    """The fixed sentence for an error that stops the run. None: only this document got no answer."""
    import anthropic

    if isinstance(error, anthropic.APIStatusError):
        return _status_text(error.status_code)
    if isinstance(error, anthropic.APITimeoutError) and _timed_out_waiting(error):
        return None
    if isinstance(error, anthropic.APIConnectionError):
        return NO_CONNECTION
    return UNEXPECTED


def chat_model(name: str, **more: Any) -> Any:
    from langchain_anthropic import ChatAnthropic

    return ChatAnthropic(
        model=name,  # type: ignore[call-arg]  # the stubs only know the aliases of these fields
        max_tokens=MAX_TOKENS,
        timeout=TIMEOUT_SECONDS,
        max_retries=MORE_TRIES,
        **more,
    )


class ModelReader:
    calls_model = True

    def __init__(self, pack: Pack, name: str, chat: Any = None):
        """`chat` is a chat model of LangChain; tests pass their own."""
        self.name = name
        self.prompt_version = prompt.prompt_version(pack)
        self._system = prompt.system_prompt(pack)
        self._chain = (chat or chat_model(name)).with_structured_output(
            prompt.answer_tool(pack), include_raw=True
        )

    def read(self, document: Document) -> Outcome:
        """The model gets the text of the document and nothing else, not even its name."""
        content = json.dumps(
            {"untrusted_document_text": document.text}, ensure_ascii=False
        )
        try:
            result = self._chain.invoke(
                [("system", self._system), ("human", content)],
                config={
                    "run_name": "model",
                    "metadata": {"prompt_version": self.prompt_version},
                },
            )
        except Exception as exc:  # noqa: BLE001 - every error is one of the two kinds
            if (reason := why_stopped(exc)) is not None:
                raise ModelStopped(reason) from None
            return Outcome(
                None,
                self.name,
                problem=NO_ANSWER_IN_TIME,
                prompt_version=self.prompt_version,
            )
        message = result["raw"]
        usage = message.usage_metadata or {}
        return Outcome(
            storable(_raw_answer(message)),
            self.name,
            input_tokens=usage.get("input_tokens"),
            output_tokens=usage.get("output_tokens"),
            prompt_version=self.prompt_version,
        )


def _raw_answer(message: Any) -> Any:
    """What the model put into the tool. If it did not use the tool once, or was cut off in the middle, the whole
    message as it came: that is not an answer, and the guard rejects it."""
    cut_off = message.response_metadata.get("stop_reason") == "max_tokens"
    if len(message.tool_calls) == 1 and not cut_off:
        return message.tool_calls[0]["args"]
    return {"message": message.content}
