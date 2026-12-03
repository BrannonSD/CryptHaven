"""Headless check of legacy vaults in the zero-knowledge client (synthetic vaults only).

Unlocks a v1 (Fernet) or v2 vault in the browser, views decrypted photos,
migrates it to v3 inside the browser, unlocks again, then rotates the data key.

    python tools/e2e_migration.py --base-url https://127.0.0.1:28443 --password ... --out shots --label v2
"""
import argparse
import os
import re
import sys
import time

from playwright.sync_api import expect, sync_playwright


def unlock(page, base, password):
    page.goto(f"{base}/", wait_until="networkidle")
    page.fill("#password", password)
    page.click("#submit")
    page.wait_for_url(re.compile(r".*/#/all$"), timeout=60000)
    expect(page.locator(".tile[data-id]").first).to_be_visible(timeout=30000)


def maintenance(page):
    page.click("#settings-btn")
    dialog = page.locator("dialog[open]")
    dialog.locator(".nav-item", has_text="Maintenance").click()
    return dialog


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--label", required=True)
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)
    problems, steps = [], []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        context = browser.new_context(viewport={"width": 1280, "height": 860}, ignore_https_errors=True)
        page = context.new_page()
        page.on("pageerror", lambda e: problems.append(f"pageerror: {e}"))
        page.on("console", lambda m: problems.append(f"console: {m.text}") if m.type == "error" and "status of 4" not in m.text else None)
        try:
            unlock(page, args.base_url, args.password)
            tiles = page.locator(".tile[data-id]").count()
            page.wait_for_function("() => document.querySelectorAll('.tile img.loaded').length >= 6", timeout=30000)
            steps.append(f"{args.label}: unlocked in the browser, {tiles} items, thumbnails decrypted")
            read_only = page.locator("#upload-btn").is_hidden()
            steps.append(f"{args.label}: read-only before migration = {read_only}")
            page.locator(".tile[data-id]").first.click()
            expect(page.locator(".viewer .slide[data-active='true'] img.full.loaded")).to_be_visible(timeout=15000)
            page.screenshot(path=os.path.join(args.out, f"{args.label}-viewer.png"), caret="initial")
            page.keyboard.press("Escape")
            steps.append(f"{args.label}: full photo decrypted and displayed")

            dialog = maintenance(page)
            dialog.locator("input[type=password]").last.fill(args.password)
            dialog.locator("button", has_text="Migrate to v3").click()
            page.locator("dialog[open] button", has_text="Migrate").last.click()
            expect(page.locator(".toast.success", has_text="re-encrypted")).to_be_visible(timeout=180000)
            steps.append(f"{args.label}: migrated to v3 inside the browser")
            page.keyboard.press("Escape")
            page.click("#lock-btn")
            expect(page.locator("#lock-screen")).to_be_visible(timeout=15000)
            unlock(page, args.base_url, args.password)
            page.wait_for_function("() => document.querySelectorAll('.tile img.loaded').length >= 6", timeout=30000)
            assert page.locator("#upload-btn").is_visible(), "vault still read-only after migration"
            steps.append(f"{args.label}: unlocks as v3 and is writable")

            dialog = maintenance(page)
            dialog.locator("input[type=password]").last.fill(args.password)
            dialog.locator("button", has_text="Rotate data key").click()
            page.locator("dialog[open] button", has_text="Rotate key").last.click()
            expect(page.locator(".toast.success", has_text="re-encrypted")).to_be_visible(timeout=180000)
            page.screenshot(path=os.path.join(args.out, f"{args.label}-rotated.png"), caret="initial")
            steps.append(f"{args.label}: data key rotated inside the browser")
            page.keyboard.press("Escape")
            page.click("#lock-btn")
            expect(page.locator("#lock-screen")).to_be_visible(timeout=15000)
            page.wait_for_load_state("networkidle")
            unlock(page, args.base_url, args.password)
            page.wait_for_function("() => document.querySelectorAll('.tile img.loaded').length >= 6", timeout=30000)
            steps.append(f"{args.label}: unlocks and decrypts after rotation")
        except Exception as exc:
            problems.append(f"FAILED: {type(exc).__name__}: {str(exc).splitlines()[0][:300]}")
            page.screenshot(path=os.path.join(args.out, f"{args.label}-failure.png"), caret="initial")
        context.close()
        browser.close()
    for step in steps:
        print("  " + step)
    for problem in problems:
        print("  ! " + problem)
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
