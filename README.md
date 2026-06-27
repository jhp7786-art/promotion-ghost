# The Promotion Ghost 👻

> _"The intern from 2019 still has root access."_

## The Shadow Risk: Permission Creep

When employees change roles, get promoted, or shift departments, they are almost always granted new system permissions to do their new jobs. However, legacy permissions from their previous roles are rarely revoked. Over a 5-year timeline, an entry-level customer service rep can easily accumulate the combined access of a Billing Admin, a Sales Manager, and an IT Support Tech simply by moving laterally through the company.

This creates massive, invisible risk profiles. If that user gets phished, the attacker inherits a master-key level of access that standard security audits completely miss because the user technically "needs" access to the system.

## The Proof of Concept

**The Promotion Ghost** is a lightweight Python data analysis tool designed to hunt for permission bloat. It ingests historical access logs and flags users whose permission scopes have grown dangerously beyond their current job title.

### How It Works

1. **The Data:** Uses a simulated dataset (`mock_perms_5_years.csv`) tracking 50+ users over a 5-year period.
2. **The Logic:** A Pandas script (`ghost_hunter.py`) calculates the net change in permissions per user.
3. **The Trap:** It specifically hunts for "Ghosts"—users whose total permission count has grown by >50% over time without a single permission ever being historically revoked.

## Setup & Installation

This PoC requires Python and Pandas.

1. Navigate to the project directory:
   ```bash
   cd promotion-ghost
   ```

````

2. Install the required dependencies:
```bash
pip install pandas

````

## Usage

Run the scanner to parse the CSV and identify bloated profiles:

```bash
python ghost_hunter.py

```

The terminal will output the flagged User IDs, their current role, and their bloat metrics.

---

_Disclaimer: This is strictly a local educational Proof of Concept designed to model enterprise Threat Intelligence mechanics. No actual enterprise data is used._

```

```
