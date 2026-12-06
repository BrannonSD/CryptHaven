"""Headless check of older vaults in the zero-knowledge client (synthetic vaults only).

Unlocks a v2 vault in the browser, views decrypted photos, migrates it to v3
inside the browser, unlocks again, then rotates the data key.

With --unsupported, checks that a v1 (Fernet) vault, which CryptHaven no longer
opens, gets a clear message and no password form.

    python tools/e2e_migration.py --base-url https://127.0.0.1:28443 --password ... --out shots --label v2
    python tools/e2e_migration.py --base-url https://127.0.0.1:28443 --password ... --out shots --label v1 --unsupported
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
    parser.add_argument("--unsupported", action="store_true", help="expect the 'format no longer supported' screen")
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
            if args.unsupported:
                page.goto(f"{args.base_url}/", wait_until="networkidle")
                expect(page.locator("#login-error")).to_be_visible(timeout=15000)
                expect(page.locator("#login-error")).to_contain_text("no longer opens")
                expect(page.locator("#password")).to_be_hidden()
                expect(page.locator("#submit")).to_be_hidden()
                page.screenshot(path=os.path.join(args.out, f"{args.label}-unsupported.png"), caret="initial")
                steps.append(f"{args.label}: refused with a clear message and no password form")
                raise SystemExit
            unlock(page, args.base_url, args.password)
            tiles = page.locator(".tile[data-id]").count()
            page.wait_for_function("() => document.querySelectorAll('.tile img.loaded').length >= 6", timeout=30000)
            steps.append(f"{args.label}: unlocked in the browser, {tiles} items, thumbnails decrypted")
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
            assert page.locator("#upload-btn").is_visible(), "upload is not available after migration"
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
        except SystemExit:
            pass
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
