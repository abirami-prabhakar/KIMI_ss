import { chromium } from "playwright";

const APP_URL = process.env.APP_URL ?? "http://127.0.0.1:5173";
const LOCAL_REPOSITORY_PATH = process.env.REPO_PATH ?? ".";
const GITHUB_REPOSITORY_URL = process.env.GITHUB_URL ?? "https://github.com/dependabot/dependabot-core";
const DEFAULT_TIMEOUT = 30000;

function log(message) {
  console.log(`[demo] ${message}`);
}

async function clickButton(page, label) {
  const button = page.locator(`button:has-text("${label}")`).first();
  if (await button.count() === 0) {
    throw new Error(`Unable to find button with label: ${label}`);
  }
  log(`Clicking: ${label}`);
  await button.scrollIntoViewIfNeeded();
  await button.click();
}

async function clickSidebar(page, label) {
  const button = page.locator(`aside.sidebar button:has-text("${label}")`).first();
  if (await button.count() === 0) {
    throw new Error(`Unable to find sidebar button: ${label}`);
  }
  log(`Sidebar navigation: ${label}`);
  await button.click();
}

async function fillInput(page, label, value) {
  const input = page.locator(`label:has-text("${label}") input`).first();
  if (await input.count() === 0) {
    throw new Error(`Unable to find input with label: ${label}`);
  }
  log(`Entering ${value} into ${label}`);
  await input.fill(value);
}

async function navigateAndPause(page, label) {
  await clickSidebar(page, label);
  await page.waitForTimeout(1500);
}

async function performDemo() {
  log(`Launching browser and opening ${APP_URL}`);
  const browser = await chromium.launch({ headless: false, args: ["--start-maximized"] });
  const context = await browser.newContext({ viewport: null });
  const page = await context.newPage();

  await page.goto(APP_URL, { waitUntil: "networkidle", timeout: DEFAULT_TIMEOUT });
  await page.waitForTimeout(2000);

  const errorToast = page.locator(".toast.error");
  if (await errorToast.count() > 0) {
    log("Warning: the dashboard may not be connected to the backend yet.");
  }

  await navigateAndPause(page, "Digital twin");
  await page.waitForTimeout(1500);

  log("Toggling twin modes and animation");
  await clickButton(page, "Simulated repair").catch(() => {});
  await clickButton(page, "Animate modeled paths").catch(() => {});
  await page.waitForTimeout(2000);

  await navigateAndPause(page, "Repository automation");
  await fillInput(page, "GitHub repository URL", GITHUB_REPOSITORY_URL);
  await clickButton(page, "Import & run KIMI").catch(() => {
    log("Could not trigger import; continuing with navigation.");
  });
  await page.waitForTimeout(5000);

  await navigateAndPause(page, "Attack model");
  await page.waitForTimeout(1500);

  await navigateAndPause(page, "SBOM inventory");
  await page.waitForTimeout(1500);

  await navigateAndPause(page, "Risk findings");
  await page.waitForTimeout(1500);

  await navigateAndPause(page, "Repair candidates");
  await page.waitForTimeout(1500);

  await navigateAndPause(page, "Release control");
  await page.waitForTimeout(1500);

  await navigateAndPause(page, "Runtime evidence");
  await page.waitForTimeout(1500);

  await navigateAndPause(page, "Trust & learning");
  await page.waitForTimeout(1500);

  log("Returning to Digital twin overview");
  await navigateAndPause(page, "Digital twin");
  await page.waitForTimeout(3000);

  log("Demo sequence complete. Keeping browser open for recording.");
  log("Press Ctrl+C to stop the script after you finish recording.");
}

performDemo().catch((error) => {
  console.error(`[demo] Error: ${error.message}`);
  process.exit(1);
});
