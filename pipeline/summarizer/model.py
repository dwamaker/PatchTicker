"""The model: the one place of the Pipeline that knows the SDK. A request in; a reply, or a named error, out.

The rest of the Summarizer and its tests speak only `Request`, `Batch`, `Reply` and `Failed`. Telling a budget error
from any other and the Message Batches are here."""

import json
import re
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass

import anthropic
import httpx2
from anthropic.types.messages.batch_create_params import Request as BatchRequest

# The platform's documented largest Message Batch: 256 MB (and 100,000 requests, past batch_max's range).
BATCH_BYTES = 256 * 1024 * 1024


@dataclass(frozen=True)
class Mend:
    """A draft sent back to the model that wrote it, once, with the faults the code found in it."""
    draft: str         # the draft reply's JSON
    instructions: str  # what to do with the draft and the list
    faults: str        # the list of its faults, JSON


@dataclass(frozen=True)
class Request:
    kind: str        # what is asked: "summary"
    incident: str    # the address of the Incident it is for
    model: str
    effort: str
    max_tokens: int
    timeout: float   # seconds
    system: tuple    # the instruction texts in order: (text, whether it is marked for the platform's cache)
    schema: dict     # the reply's JSON schema
    text: str        # the input
    mend: Mend | None = None  # none: a new reply is asked for


@dataclass(frozen=True)
class Batch:
    """A call of the Message Batches, started and ended as a request is. "batch": these requests sent as one batch at
    half price, the cache an hour long; its reply is the batch's id. "results": what came of batch `id`: None while it
    runs; once ended, {a request's custom id: its Reply, its Failed (`errored`), or None when it expired or was
    canceled}. "list": [(its id, when it was made in seconds, whether it has ended)] of each batch of the key's
    Workspace made at or after `since`, the newest first."""
    kind: str
    timeout: float        # seconds
    requests: tuple = ()  # "batch": (a custom id, a Request) each
    id: str = ""          # "results": the batch's id
    since: float = 0      # "list": seconds
    incident: str = ""    # for the log line of a failure, as a Request's
    model: str = ""


@dataclass(frozen=True)
class Reply:
    stop: str        # how it stopped: "end_turn", "max_tokens", ...
    text: str        # the reply's text, its JSON
    input: int       # tokens
    output: int
    cache_read: int
    cache_written: int
    category: str | None = None  # of a refusal ("cyber", ...), where the platform names one


class Failed(Exception):
    """The platform gave no reply: what it said, or what went wrong on the way. `budget`: it is out of money (402, or a
    400 naming the credit balance, a usage limit or a spend limit), which no asking again helps until it is paid.
    `too_long`: the request is too long for the platform (413, or a 400 saying the prompt is too long), which no
    asking again helps either: a try of its Summary. `errored`: a request of an ended batch that the platform answered
    with an error: a try of its Summary. `gone`: a batch the platform does not know, or no more (404)."""

    def __init__(self, message, budget=False, too_long=False, errored=False, gone=False):
        super().__init__(message)
        self.budget, self.too_long, self.errored, self.gone = budget, too_long, errored, gone


BUDGET = re.compile(r"credit balance|usage limit|spend limit", re.I)
TOO_LONG = "prompt is too long"


def messages(request):
    """The turns of a request: its input; for a mend then the draft, as the model's own turn, and its faults."""
    turns = [{"role": "user", "content": request.text}]
    if request.mend:
        turns += [{"role": "assistant", "content": request.mend.draft},
                  {"role": "user", "content": f"{request.mend.instructions.rstrip()}\n\nFAULTS (JSON):\n{request.mend.faults}"}]
    return turns


def params(request, ttl=None):
    """The Messages API's parameters of a request; `ttl`: the cache's time-to-live ("1h" in a batch)."""
    cache = {"type": "ephemeral"} | ({"ttl": ttl} if ttl else {})
    return {"model": request.model, "max_tokens": request.max_tokens,
            "system": [{"type": "text", "text": text} | ({"cache_control": cache} if cached else {})
                       for text, cached in request.system],
            "output_config": {"effort": request.effort, "format": {"type": "json_schema", "schema": request.schema}},
            "messages": messages(request)}


def size(request):
    """What a request adds to a batch, in bytes: its parameters as sent."""
    return len(json.dumps(params(request, "1h"), ensure_ascii=False).encode("utf-8"))


def reply(message):
    usage = message.usage
    # The model thinks first: its reply is the text blocks, never the first block.
    return Reply(message.stop_reason, "".join(block.text for block in message.content if block.type == "text"),
                 usage.input_tokens, usage.output_tokens, usage.cache_read_input_tokens or 0,
                 usage.cache_creation_input_tokens or 0,
                 getattr(getattr(message, "stop_details", None), "category", None))


def outcome(result):
    """What came of one request of an ended batch."""
    if result.type == "succeeded":
        return reply(result.message)
    if result.type == "errored":
        error = result.error.error
        return Failed(f"batch request errored: {error.type}: {error.message}", errored=True,
                      too_long=TOO_LONG in error.message)
    return None  # expired or canceled: asked again, no try


class Model:
    def __init__(self, api_key=None, transport=None, at_once=1):
        """`transport`: for the module's own test, a local one; none, the network. `api_key`: none, the SDK reads it
        from its own environment variable. No retry of the SDK's own: when to ask again is the Summarizer's (a wait here would be
        a real wait, on no clock of its). `at_once`: the requests that may be on their way at once, each on a thread
        of its own; one client serves them all (its HTTP client is safe across threads)."""
        more = {"http_client": anthropic.DefaultHttpxClient(transport=transport)} if transport else {}
        self.client = anthropic.Anthropic(api_key=api_key, max_retries=0, **more)
        self.key = self.client.api_key  # the one in use: given, or read by the SDK from its environment
        self.pool, self.flying = ThreadPoolExecutor(at_once), {}  # a request on its way: its future -> it

    def start(self, request):
        """Sends a request on a thread of its own and returns at once: `ended` gives what came of it."""
        self.flying[self.pool.submit(self.ask, request)] = request

    def ended(self, timeout):
        """(a request started, its Reply or its Failed) of one that ended, the first started of those; None when none
        ends within `timeout` seconds. Any other error of its thread is raised here."""
        done, _ = wait(self.flying, timeout, FIRST_COMPLETED)
        if not done:
            return None
        future = next(one for one in self.flying if one in done)
        request = self.flying.pop(future)
        try:
            return request, future.result()
        except Failed as error:
            return request, error

    def ask(self, request):
        try:
            if isinstance(request, Batch):
                return self.batch(request)
            return reply(self.client.messages.create(**params(request), timeout=request.timeout))
        except anthropic.APIError as error:
            status = getattr(error, "status_code", None)
            raise Failed(self.said(error), status == 402 or status == 400 and bool(BUDGET.search(str(error))),
                         status == 413 or status == 400 and TOO_LONG in str(error),
                         gone=status == 404 and isinstance(request, Batch)) from None
        except (anthropic.AnthropicError, httpx2.HTTPError, OSError, ValueError) as error:
            # Not the platform's answer but the way's (the results of a batch are read as they come, past the SDK's
            # own errors): the platform's failure as any other, asked again after the wait, never the process's end.
            raise Failed(self.said(error)) from None

    def said(self, error):
        text = f"{type(error).__name__}: {error}"
        if self.key:  # never in a log line or an alert
            text = text.replace(self.key, "***")
        return text  # cut where it is kept (`reason_chars`) or said in an alert

    def batch(self, call):
        batches = self.client.messages.batches
        if call.kind == "batch":
            return batches.create(requests=[BatchRequest(custom_id=custom, params=params(request, "1h"))
                                            for custom, request in call.requests], timeout=call.timeout).id
        if call.kind == "list":
            listed = []
            for batch in batches.list(timeout=call.timeout):  # its pages read as it goes, the newest batch first
                made = batch.created_at.timestamp()
                if made < call.since:
                    break
                listed.append((batch.id, made, batch.processing_status == "ended"))
            return listed
        batch = batches.retrieve(call.id, timeout=call.timeout)
        if batch.processing_status != "ended":
            return None
        if not batch.results_url:  # ended with nothing to read: let go, its Incidents due as before
            raise Failed(f"batch {call.id} ended with no results", gone=True)
        return {item.custom_id: outcome(item.result) for item in batches.results(call.id, timeout=call.timeout)}

    def close(self):
        self.pool.shutdown(wait=False, cancel_futures=True)  # a request on its way is asked again at the next start
        self.client.close()
