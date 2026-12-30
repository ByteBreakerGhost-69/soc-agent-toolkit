"""soc-agent setup, keys and model: choose an AI provider and store API keys."""

from __future__ import annotations

import getpass
import sys
from argparse import Namespace

from .. import ai, config, settings
from .common import EXIT_OK, EXIT_RUNTIME_ERROR, InputError, console, err_console, print_json, safe
from .ui import ACCENT, action, error, hook

_SHOWN_MODELS = 25
_INTEL = {"virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB", "otx": "AlienVault OTX"}


def label(service: str) -> str:
    return _INTEL.get(service) or ai.PROVIDERS[service].label


def _ask(prompt: str) -> str:
    return console.input(f"  [{ACCENT}]?[/] {prompt} ").strip()


def _check_key(value: str) -> str:
    value = value.strip()
    if not value:
        raise InputError("No key was entered.")
    if any(c.isspace() or not c.isprintable() for c in value) or not value.isascii():
        raise InputError("That does not look like an API key: it contains spaces or special characters.")
    return value


def _read_key(service: str) -> str:
    """Without echo from a terminal, or one line from a pipe. Never from an argument, which shells record."""
    if sys.stdin.isatty():
        return _check_key(getpass.getpass(f"  Paste the {label(service)} API key (it stays hidden): "))
    return _check_key(sys.stdin.readline())


def cmd_keys(args: Namespace) -> int:
    if args.keys_command == "set":
        settings.set_key(args.service, _read_key(args.service))
        action("Save key", label(args.service))
        hook(f"Stored in {safe(settings.path())}, readable only by you")
        if settings.key_source(args.service) == "environment":
            hook(f"[yellow]{settings.KEY_VARS[args.service]} is set as well and takes precedence[/yellow]", first=False)
        return EXIT_OK
    if args.keys_command == "remove":
        settings.set_key(args.service, None)
        action("Remove key", label(args.service))
        still_set = settings.key_source(args.service) == "environment"
        hook(f"{settings.KEY_VARS[args.service]} is still set in the environment" if still_set else "Removed")
        return EXIT_OK

    rows = {service: settings.key_source(service) for service in settings.KEY_VARS}
    if args.json:
        print_json(rows)
        return EXIT_OK
    action("API keys")
    for position, (service, source) in enumerate(rows.items()):
        key = settings.api_key(service)
        state = f"{safe(settings.mask(key))} [dim]({source})[/dim]" if key else "[dim]not set[/dim]"
        hook(f"{service:<12} {state}", first=position == 0)
    return EXIT_OK


def _pick_model(provider: str) -> str:
    """Let the user choose from the provider's live list, or type any name."""
    try:
        with err_console.status("Loading models"):
            models = ai.list_models(provider)
    except ai.AIError as exc:
        error(exc)
        models = []
    if provider == "ollama" and not models:
        hook("No local models found. Install one first, for example: ollama pull MODEL", first=False)
    query = ""
    while True:
        matches = [m for m in models if query.lower() in m.lower()]
        for number, name in enumerate(matches[:_SHOWN_MODELS], 1):
            console.print(f"  [dim]{number:>3}[/dim]  {safe(name)}")
        if len(matches) > _SHOWN_MODELS:
            console.print(f"       [dim]{len(matches) - _SHOWN_MODELS} more, type part of a name to filter[/dim]")
        choice = _ask("Model: number, name" + (" or filter" if models else ""))
        if choice.isdigit() and 1 <= int(choice) <= min(len(matches), _SHOWN_MODELS):
            return matches[int(choice) - 1]
        if choice in models or (choice and not any(choice.lower() in m.lower() for m in models)):
            return choice
        query = choice


def _test(provider: str) -> bool:
    """One tiny request, because only an answer proves that key and model work together."""
    action("Test", label(provider))
    try:
        with err_console.status("Waiting for an answer"):
            conversation = ai.start("Answer with one word.")
            conversation.add_user("Reply with OK.")
            conversation.send()
    except ai.AIError as exc:
        error(exc)
        return False
    chosen = ai.selection()
    hook(f"[green]Works[/green] with {safe(chosen.model if chosen else '')}")
    return True


def cmd_model(args: Namespace) -> int:
    if not args.provider:
        chosen = ai.selection()
        if args.json:
            print_json({"provider": chosen.provider.id if chosen else None, "model": chosen.model if chosen else None})
            return EXIT_OK
        action("AI model")
        hook(f"{chosen.provider.label}, {safe(chosen.model or 'no model')}" if chosen else "No provider chosen")
        hook(f"[dim]Change it: soc-agent model PROVIDER [MODEL], with {', '.join(ai.PROVIDERS)}[/dim]", first=False)
        return EXIT_OK
    provider = ai.PROVIDERS[args.provider]
    if provider.needs_key and not settings.api_key(provider.id):
        raise InputError(f"{provider.label} needs an API key first: soc-agent keys set {provider.id}")
    if provider.id == "custom" and not (args.base_url or settings.base_url_for("custom")):
        raise InputError("Give the address of the server: --base-url https://.../v1")
    model = args.model
    if model is None:
        if args.base_url:
            settings.choose_model(provider.id, None, args.base_url)
        if not sys.stdin.isatty():
            raise InputError(f"Name a model: soc-agent model {provider.id} MODEL")
        model = _pick_model(provider.id)
    settings.choose_model(provider.id, model, args.base_url)
    action("Use model", model)
    hook(provider.label)
    return EXIT_OK


def cmd_setup(_: Namespace) -> int:
    if not sys.stdin.isatty():
        raise InputError("setup needs a terminal. Use 'soc-agent keys set' and 'soc-agent model' in scripts.")
    action("Setup")
    hook("Everything is optional. Without AI, analysis and reports work offline.")
    console.print()
    providers = list(ai.PROVIDERS.values())
    for number, provider in enumerate(providers, 1):
        note = " [dim]logs stay on this computer[/dim]" if provider.id == "ollama" else ""
        console.print(f"  [dim]{number}[/dim]  {provider.label}{note}")
    console.print("  [dim]0[/dim]  No AI")
    choice = _ask("Which AI should answer your questions?")
    code = EXIT_OK
    if choice.isdigit() and 1 <= int(choice) <= len(providers):
        code = _setup_provider(providers[int(choice) - 1])
    elif choice == "0":
        settings.update(provider=None)

    console.print()
    for service in config.THREAT_INTEL:
        if settings.api_key(service):
            continue
        key = getpass.getpass(f"  {label(service)} API key for reputation checks (Enter to skip): ")
        if key.strip():
            settings.set_key(service, _check_key(key))
    action("Saved")
    hook(safe(settings.path()))
    return code


def _setup_provider(provider: ai.Provider) -> int:
    base_url = None
    if not ai.Selection(provider, "", provider.base_url).is_local and provider.id != "ollama":
        console.print(
            f"  [yellow]Incidents and raw log lines go to {provider.label} when you use AI, with names and secrets replaced.[/yellow]"
        )
    if provider.id in ("ollama", "custom"):
        default = settings.base_url_for(provider.id) or provider.base_url
        base_url = _ask("Server address" + (f" [dim]({default})[/dim]" if default else ", such as https://host/v1:"))
        base_url = base_url or default
        if not base_url:
            raise InputError("A server address is needed.")
    if provider.id != "ollama":
        if provider.key_page:
            console.print(f"  [dim]Get a key: {provider.key_page}[/dim]")
        current = settings.api_key(provider.id)
        hint = "Enter keeps the current one" if current else "Enter if none is needed" if not provider.needs_key else ""
        key = getpass.getpass(f"  {provider.label} API key{f' ({hint})' if hint else ''}: ")
        if key.strip():
            settings.set_key(provider.id, _check_key(key))
        elif not current and provider.needs_key:
            raise InputError("No key was entered.")
    settings.choose_model(provider.id, None, base_url)
    settings.choose_model(provider.id, _pick_model(provider.id))
    return EXIT_OK if _test(provider.id) else EXIT_RUNTIME_ERROR
