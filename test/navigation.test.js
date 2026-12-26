import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const root = new URL('../', import.meta.url).pathname;
const read = (name) => readFileSync(join(root, 'public', name), 'utf8');

for (const page of ['index.html', 'products.html', 'product.html', 'privacy.html', 'terms.html', 'disclaimer.html']) {
  test(`${page} has Admin login above and customer/staff login in Make an enquiry`, () => {
    const html = read(page);
    assert.match(html, /class="admin-login-link" href="\/admin"/);
    assert.match(html, /class="[^"]*enquiry-toggle[^"]*"[^>]*>Make an enquiry/);
    assert.match(html, /class="enquiry-menu"[^>]*hidden/);
    assert.match(html, /href="\/account">Customer login<\/a>/);
    assert.match(html, /href="\/staff">Staff login<\/a>/);
    assert.doesNotMatch(html, /topline[\s\S]{0,400}href="\/staff">Staff access/);
    assert.doesNotMatch(html, /topline[\s\S]{0,400}href="\/account">Customer account/);
  });
}

test('product catalogue opens with Medicines selected and supports all categories', () => {
  const html = read('products.html');
  assert.match(html, /<option value="Medicines" selected>Medicines<\/option>/);
  assert.match(html, /<option value="all">All categories<\/option>/);
  const script = read('assets/products.js');
  assert.match(script, /category\.value='Medicines'/);
  assert.ok(script.includes('MEDICINES / ${String(index+1)'), 'product cards should use the Medicines portfolio label');
});

test('admin product editor defaults new products to Medicines and lists existing categories', () => {
  const html = read('admin.html');
  assert.match(html, /name="category" list="product-category-options" placeholder="Medicines"/);
  assert.match(html, /<datalist id="product-category-options"><option value="Medicines"><\/option><\/datalist>/);
  const script = read('assets/admin.js');
  assert.match(script, /f\.elements\.category\.value=p\?\.category\|\|'Medicines'/);
});

test('site JavaScript supports accessible enquiry menu toggling and Escape close', () => {
  const script = read('assets/site.js');
  assert.match(script, /enquiryToggle\.addEventListener\('click'/);
  assert.match(script, /event\.key==='Escape'/);
  assert.match(script, /closeEnquiryMenu\(\)/);
});
