# site-analytics

A lightweight command line tool that parses standard HTTP access logs and
produces a visitor analytics summary. The report highlights the number of hits,
unique visitors, top content, referrers, user agents and performs RDAP lookups
for each IP address to provide company/organisation level details.

## Features

- Parse combined Apache/Nginx log format.
- Aggregate hits per day, per path, referrer and user agent.
- Enrich visitor IPs with organisation, country and network data using RDAP.
- Output a concise text summary suitable for quick inspection.

## Usage

Install the dependencies:

```bash
pip install -r requirements.txt
```

Then run the analytics tool against one or more log files:

```bash
python analytics.py /var/log/nginx/access.log
```

To combine and analyse multiple rotated logs:

```bash
python analytics.py /var/log/nginx/access.log /var/log/nginx/access.log.1
```

By default the tool shows the top 10 entries in each category. Adjust the
number with `--top`:

```bash
python analytics.py /var/log/nginx/access.log --top 5
```

The script prints a plain text report, for example:

```
Website analytics summary
==========================
Total hits: 2345
Unique visitors: 412

Hits per day:
  2024-04-08: 125
  2024-04-09: 184

Top content (by hits):
  /: 540
  /blog: 320

Visitor details:
  203.0.113.10 (Example Corp, US, EXAMPLE-NET) - 42 hits between 2024-04-09T08:12:11+00:00 and 2024-04-09T09:45:57+00:00
```

> **Note:** RDAP lookups rely on third-party registries and may be rate limited.
> For higher throughput you can cache or hydrate organisation details in advance.
