# fvault website

Static landing page for fvault. No build step, no dependencies:

- `index.html` - the page (fresh marketing copy, not a copy of the README)
- `style.css` - all styling (dark hero, glowing accents, responsive)
- `script.js` - mobile menu, scroll reveal, copy buttons
- `logo.jpg` - the project logo

## Preview locally

```bash
# just open it
xdg-open index.html        # or double-click the file

# or serve it
python3 -m http.server 8080
```

## Hosting

- **GitHub Pages (built in)**: the workflow
  [`.github/workflows/pages.yml`](../.github/workflows/pages.yml) publishes
  this folder automatically on every push to `main`. One-time setup: repo
  **Settings -> Pages -> Source: GitHub Actions**. Add your domain under
  **Settings -> Pages -> Custom domain**.
- **Netlify / Cloudflare Pages / Vercel**: drag this folder in, or point the
  project at the `website/` directory. No build command needed.

The GitHub links point to `https://github.com/FaezBun/fvault`.
