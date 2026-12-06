# fvault website

Static landing page for fvault. No build step, no dependencies - one
`index.html` with embedded CSS and a copy of the logo.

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
