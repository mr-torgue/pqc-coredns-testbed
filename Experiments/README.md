# Experiments Directory

This directory is structured to organize scripts and data for running experiments and analyzing results. Here's how it works:

## Directory Structure

```
Experiments/
├── README.md           # This file
├── public data         # Include data here if you want to share it
└── scripts/            # Only this directory is synced with GitHub
    ├── running_experiments/  # Scripts for running experiments
    ├── analyzing_data/       # Scripts for analyzing experiment data
    └── archive/          # Old or deprecated scripts
```

## Git Sync Behavior

- **Only the `scripts` and `public data` directory is synced with GitHub.** All other subdirectories (e.g., experiment results, logs, etc.) are ignored.
- If you want to track additional files or directories, update the `.gitignore` file accordingly.

## Adding New Scripts

- Place scripts for **running experiments** in `scripts/running_experiments/`.
- Place scripts for **analyzing data** in `scripts/analyzing_data/`.
- Move old or deprecated scripts to `scripts/archive/`.

## Adding Public Data
Please zip the data before putting it in the `public data` directory (we use github large file storage).