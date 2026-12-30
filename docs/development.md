# Development

Patch Ticker is two things: the Pipeline (`pipeline/`, Python 3.13) that collects, summarizes and publishes, and the
site (`web/`, `edge/`) on Cloudflare Pages. They meet only in the files of one Cloudflare R2 bucket.

## The Pipeline

Four parts run as services of their own, from one image, over one SQLite store:

| Part | Command | What it does |
| --- | --- | --- |
| Fetcher | `python -m pipeline <settings.toml>` | Reads every Source on its own schedule and keeps what it received |
| Processor | `python -m pipeline.processor <settings.toml>` | Joins the answers into Incidents; looks up each Linux distribution's fix status |
| Summarizer | `python -m pipeline.summarizer <settings.toml>` | Has the model write the Summaries in English and Korean, and checks them by rule |
| Publisher | `python -m pipeline.publisher <settings.toml>` | Writes the site's files to the bucket |

A part that stops does not stop the others, but for one: with no sign of life from the Processor for about half an hour the Fetcher stops fetching until it is back.

### Run it

1. Make a data folder. Copy into it from `pipeline/`: `settings.toml`, `story_words.txt`, `unreadable_hosts.txt`,
   `news_hosts.txt`, `well_known.json`, `libraries.json`, `vendors.json`, `cnas.json` and `distributions.json`.
2. In `settings.toml`, write `contact` (an address the operator of a Source can reach; there is no default). For a site of
   your own, change `site_address` and `data_address` too.
3. Write the keys in `pipeline/fetcher.env`, never in the settings:

   | Name | For |
   | --- | --- |
   | `FETCHER_ANTHROPIC_API_KEY` | The Summaries. Every request is paid. Without it nothing is summarized |
   | `FETCHER_R2_ENDPOINT`, `FETCHER_R2_ACCESS_KEY_ID`, `FETCHER_R2_SECRET_ACCESS_KEY`, `FETCHER_R2_BUCKET` | The bucket. Needed once `bucket = true` |
   | `FETCHER_NVD_API_KEY`, `FETCHER_GITHUB_TOKEN` | Higher request limits |
   | `FETCHER_DISCORD_WEBHOOK` | Alerts |

4. Make the folder writable by the image's user (`chown 65534`), then start:

   ```sh
   FETCHER_DATA=/path/to/data docker compose -f pipeline/compose.yaml up -d --build
   ```

As shipped, `bucket = false`: the Pipeline collects and summarizes but publishes nothing. Every number is a setting,
explained beside its line in `settings.toml`. The logs are in the data folder's `log/`.

## The site

No build step. `web/` is the static page. `web/_worker.js` is the site's one Cloudflare Function (Incident pages,
lists, feeds, sitemaps, link-preview images and `/api/check`): it picks the renderer in `edge/` by the address, and they
read the bucket through a binding named `DATA`. `web/_routes.json` lists the addresses that reach it. `/api/check` uses a Workers AI binding named `AI` to guess a product name it does not know; without
the binding it answers without guesses.

```sh
npx wrangler@4 pages deploy web --project-name <your project>
```

Run it from the repository root. On `localhost` the page reads its data from `web/data/`
(not in git).

Tests, with Node 24:

```sh
node --test tests/*.test.mjs
```

## What is not in this repository

The Pipeline's own tests are not published: their samples hold pages of other sites as received.
