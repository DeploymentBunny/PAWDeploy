# PAWDeploy website

This folder is the source for the static GitHub Pages website. It is intentionally separate from the local Windows and Hyper-V application.

## Publishing

The workflow in `.github/workflows/pages.yml` publishes this folder when changes are pushed to `main`. Enable it once in the repository:

1. Open **Settings → Pages**.
2. Set **Build and deployment → Source** to **GitHub Actions**.
3. Push a change to `main`, or run **Deploy GitHub Pages** from the Actions tab.

The project site URL is `https://deploymentbunny.github.io/PAWDeploy/` after the first successful deployment.

## Updating content

- Edit `index.html` for the landing page, `guides.html` for documentation links, and `gallery.html` for visuals.
- Keep shared styles in `assets/site.css` and the small responsive-navigation script in `assets/site.js`.
- Add optimized, web-ready images to `assets/images/` and reference them with paths relative to the page, for example `assets/images/example.webp`.
- The existing theme artwork in `assets/images/` is copied from `PAWDeploy/Assets/img/`. When replacing it, keep filenames or update the references in the pages and CSS.
- Link detailed guides to their rendered Markdown pages on GitHub so the content has one maintained source.
- Before publishing screenshots, remove real names, domains, IP addresses, tokens and other environment-specific details.
