'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const { generatedOutputForPathname } = require('../lib/site-output-path');

const ROOT = path.resolve(__dirname, '..');
const WIREHOLD_HREF = 'https://www.wirehold.com/';
const INCLUDE = '{% include "partials/footer-wirehold.njk" %}';
const ANCHOR_RE = /<a\b[^>]*\bhref="https:\/\/www\.wirehold\.com\/"[^>]*>\s*Wire Hold LLC\s*<\/a>/g;
const HREF_RE = /href="https:\/\/www\.wirehold\.com\/"/g;
const BUILT_ROUTES = Object.freeze([
  '/',
  '/about/',
  '/docs/',
  '/recipes/',
  '/cve-database/',
  '/quickstart/',
]);
const FORBIDDEN = Object.freeze([
  /vCISO/i,
  /stevo\.ai/i,
  /\b623[\s.-]*\d{3}[\s.-]*\d{4}\b/,
  /\b814[\s.-]*\d{3}[\s.-]*\d{4}\b/,
  /[A-Za-z0-9._%+-]+@gmail\.com/i,
  /Daybreak Red/i,
  /Mythos 5\.1/i,
  /\breseller\b/i,
  /\$\d/,
]);

const read = (...parts) => fs.readFileSync(path.join(ROOT, ...parts), 'utf8');

function outputRoot() {
  return path.resolve(process.env.SITE_OUTPUT_DIR || path.join(ROOT, 'public'));
}

function countMatches(html, pattern) {
  const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
  return [...String(html || '').matchAll(new RegExp(pattern.source, flags))].length;
}

function matchTag(html, tag) {
  const match = String(html || '').match(
    new RegExp(`<${tag}\\b[^>]*>[\\s\\S]*?</${tag}>`, 'i'),
  );
  if (!match) return { text: '', start: -1, end: -1 };
  return { text: match[0], start: match.index, end: match.index + match[0].length };
}

function navsOutsideFooter(html, footer) {
  const navs = [];
  for (const match of String(html || '').matchAll(/<nav\b[^>]*>[\s\S]*?<\/nav>/gi)) {
    const start = match.index;
    const end = start + match[0].length;
    if (footer.start !== -1 && start >= footer.start && end <= footer.end) continue;
    navs.push(match[0]);
  }
  return navs.join('\n');
}

function expandIncludes(source, seen = new Set()) {
  return String(source).replace(/\{%-?\s*include\s+"([^"]+)"\s*-?%\}/g, (_, name) => {
    const key = name.replace(/\\/g, '/');
    if (seen.has(key)) return '';
    seen.add(key);
    return expandIncludes(read('_includes', ...key.split('/')), seen);
  });
}

function composeLayout(route) {
  const relative =
    route === '/'
      ? path.join('_includes', 'layouts', 'home-static.html')
      : path.join('_includes', 'layouts', 'docs.njk');
  return expandIncludes(read(relative));
}

function pageHtml(route) {
  const built = generatedOutputForPathname(outputRoot(), route);
  if (built) return fs.readFileSync(built, 'utf8');
  return composeLayout(route);
}

function assertNoForbiddenCopy(text, label) {
  for (const pattern of FORBIDDEN) {
    assert.doesNotMatch(text, pattern, `${label} must not contain ${pattern}`);
  }
}

function assertWireholdFooter(html, label) {
  const footer = matchTag(html, 'footer');
  const header = matchTag(html, 'header');
  const main = matchTag(html, 'main');
  const topNav = navsOutsideFooter(html, footer);

  assert.notEqual(footer.start, -1, `${label} must render a footer`);
  assert.equal(countMatches(footer.text, ANCHOR_RE), 1, `${label} footer must have one Wire Hold LLC anchor`);
  assert.equal(countMatches(footer.text, HREF_RE), 1, `${label} footer must use the canonical Wire Hold href once`);
  assert.match(
    footer.text,
    /<a href="https:\/\/www\.wirehold\.com\/" rel="noopener noreferrer">Wire Hold LLC<\/a>/,
    `${label} footer must keep locked Wire Hold copy`,
  );
  assert.equal(countMatches(html, ANCHOR_RE), 1, `${label} must render Wire Hold LLC exactly once`);
  assert.equal(countMatches(html, HREF_RE), 1, `${label} must use the canonical href exactly once`);
  assert.equal(countMatches(header.text, HREF_RE), 0, `${label} header must not mention Wire Hold`);
  assert.equal(countMatches(header.text, ANCHOR_RE), 0, `${label} header must not mention Wire Hold`);
  assert.equal(countMatches(main.text, HREF_RE), 0, `${label} main must not mention Wire Hold`);
  assert.equal(countMatches(topNav, HREF_RE), 0, `${label} top nav must not mention Wire Hold`);
  assert.doesNotMatch(footer.text, /<script\b/i, `${label} footer must not add inline script`);
  assertNoForbiddenCopy(footer.text, `${label} footer`);
}

test('home and docs footers share one understated Wire Hold partial', () => {
  const partial = read('_includes', 'partials', 'footer-wirehold.njk');
  const home = read('_includes', 'layouts', 'home-static.html');
  const docs = read('_includes', 'layouts', 'docs.njk');
  const head = read('_includes', 'partials', 'head-common.njk');
  const landing = read('_includes', 'layouts', 'home.njk');
  const redirect = read('_includes', 'layouts', 'redirect.njk');
  const homeFooter = matchTag(home, 'footer').text;
  const docsFooter = matchTag(docs, 'footer').text;

  assert.equal(partial.trim(), `<p class="footer-wirehold">AI &amp; cybersecurity consulting by <a href="${WIREHOLD_HREF}" rel="noopener noreferrer">Wire Hold LLC</a></p>`);
  assert.doesNotMatch(partial, /<script\b/i);
  assert.doesNotMatch(partial, /<button\b/i);
  assertNoForbiddenCopy(partial, 'Wire Hold partial');

  assert.match(homeFooter, /class="footer-nav"/);
  assert.match(homeFooter, /\{% include "partials\/footer-donations\.njk" %\}/);
  assert.match(homeFooter, /\{% include "partials\/footer-wirehold\.njk" %\}/);
  assert.equal(homeFooter.split(INCLUDE).length - 1, 1);

  assert.match(docsFooter, /data-brand-host>\{\{ site\.footer\.copyright \}\}<\/span>/);
  assert.match(docsFooter, /\{% include "partials\/footer-donations\.njk" %\}/);
  assert.match(docsFooter, /\{% include "partials\/footer-wirehold\.njk" %\}/);
  assert.equal(docsFooter.split(INCLUDE).length - 1, 1);

  assert.match(home, /<link rel="stylesheet" href="\/css\/footer-wirehold\.css">/);
  assert.match(head, /<link rel="stylesheet" href="\/css\/footer-wirehold\.css">/);
  assert.doesNotMatch(landing, /<footer\b/);
  assert.doesNotMatch(redirect, /<footer\b/);
  assert.doesNotMatch(redirect, /wirehold/i);
  assert.doesNotMatch(redirect, /Wire Hold/);
  assert.equal(redirect.split(INCLUDE).length - 1, 0);
});

test('Wire Hold footer CSS stays single-line and matches existing footer type', () => {
  const css = read('assets', 'css', 'footer-wirehold.css');

  assert.match(css, /\.footer-wirehold\s*\{[^}]*font-size:\s*inherit;/);
  assert.match(css, /\.footer-wirehold\s*\{[^}]*color:\s*inherit;/);
  assert.match(css, /\.footer-inner > \.footer-wirehold\s*\{[^}]*grid-column:\s*1 \/ -1;/);
  assert.doesNotMatch(css, /banner/i);
  assert.doesNotMatch(css, /\.button\b/);
  assert.doesNotMatch(css, /border-radius:\s*999px/);
  assert.doesNotMatch(css, /min-height:\s*44px/);
  assertNoForbiddenCopy(css, 'Wire Hold CSS');
});

test('built homepage and docs pages render Wire Hold once inside footer', () => {
  for (const route of BUILT_ROUTES) {
    assertWireholdFooter(pageHtml(route), route);
  }
});

test('redirect layout never gains a Wire Hold placement', () => {
  const redirect = read('_includes', 'layouts', 'redirect.njk');
  assert.equal(countMatches(redirect, HREF_RE), 0);
  assert.equal(countMatches(redirect, ANCHOR_RE), 0);
  assert.doesNotMatch(expandIncludes(redirect), /Wire Hold/);
});
