#!/usr/bin/env python3
"""Make the CryptoBench report's tables and plots from raw.csv.

Run it after my_project.py has produced one or more runs:

    python analyse_results.py results/run-1 results/run-2
    python analyse_results.py                 # every results/*/raw.csv

For each run directory it reads raw.csv and writes these files into the same directory:

    tables.md            the report's three tables (milliseconds, 3 significant figures)
                         with the plots and an environment summary for Part 1
    tables.tex           the same three tables for LaTeX (booktabs), shaped like spec Table 4
    summary.csv          every measurement at full precision: n, median, Q1, Q3, IQR (ns and ms)
    kem.png / .pdf       Part 2 plot: median keygen, encapsulate, decapsulate; log time axis
    signature.png / .pdf Part 3 plot: median keygen, sign, verify; log time axis
    aead.png / .pdf      Part 4 plot: median encrypt time against message length; log-log

Given two or more runs, it also writes comparison.md next to the run directories (for
example results/comparison.md). It lists every median of each later run divided by the
first run's, which is the raw material for "what the second environment changed" (Part 6).

The statistics follow the spec's "How to Measure", steps 3 and 4 (Crypto-Project.pdf):
run 0, the warm-up, is left out; the median and the quartiles of the remaining 100 runs
(20 for RSA key generation) come from Python's statistics module, with the quartiles from
statistics.quantiles(times, n=4); the IQR is Q3 - Q1. No mean is reported anywhere.

The spec allows any tool for the tables and plots ("for the tables and plots you may use
any tools you like"), so this script uses matplotlib (see requirements-analysis.txt).
my_project.py itself needs only pyca/cryptography and the standard library.
"""

import argparse
import csv
import glob
import json
import math
import os
import statistics
import sys
from collections import defaultdict
from typing import NamedTuple

import matplotlib

matplotlib.use("Agg")  # write image files only; no window is needed
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FixedLocator, FuncFormatter, LogLocator, NullFormatter, NullLocator  # noqa: E402

# The spec's Tables 1-3. Names are spelt exactly as there, in the order the report lists them.
PARTS = {
    "kem": {
        "title": "Key establishment",
        "report_part": 2,
        "algorithms": ["RSA-OAEP-3072", "RSA-OAEP-7680", "ECDH-P-256", "ECDH-P-384", "ECDH-P-521",
                       "X25519", "ML-KEM-768", "ML-KEM-1024"],
        "operations": ["keygen", "encapsulate", "decapsulate"],
    },
    "signature": {
        "title": "Digital signatures",
        "report_part": 3,
        "algorithms": ["RSA-PSS-3072", "RSA-PSS-7680", "ECDSA-P-256", "ECDSA-P-384", "ECDSA-P-521",
                       "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
        "operations": ["keygen", "sign", "verify"],
    },
    "aead": {
        "title": "Authenticated encryption",
        "report_part": 4,
        "algorithms": ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305", "AES-256-GCM-SIV"],
        "operations": ["encrypt", "decrypt"],
    },
}
AEAD_MESSAGE_LENGTHS = [64, 1024, 16_384, 1_048_576]
RUNS, RSA_KEYGEN_RUNS = 101, 21  # spec "How to Measure", step 2
CSV_HEADER = ["part", "algorithm", "operation", "message_bytes", "run", "nanoseconds"]

# The spec's file layout: results/run-1 is the usual machine, results/run-2 the second environment.
ROLES = {"run-1": "usual machine", "run-2": "second environment"}

# Plot styling. The colours are the first four categorical slots of the dataviz reference
# palette, in fixed order. Slots 1-3 are validated as colour-blind safe for every pair (the
# three operations in the bar charts). Slots 1-4 are validated for neighbouring series (the
# four lines of the AEAD chart), and the lines also get different markers, so identity never
# depends on colour alone. The chrome is recessive: hairline solid grid, no top/right frame.
SERIES = ("#2a78d6", "#eb6834", "#1baf7a", "#eda100")  # blue, orange, aqua, yellow
MARKERS = ("o", "s", "^", "D")
SURFACE = "#ffffff"  # white, for a printed report
INK = "#0b0b0b"  # titles
INK_SECONDARY = "#52514e"  # axis labels, tick labels, legend text
GRIDLINE = "#e1e0d9"
AXIS_LINE = "#c3c2b7"


class Summary(NamedTuple):
    """The reported statistics of one measurement, in nanoseconds."""

    n: int
    median: float
    q1: float
    q3: float

    @property
    def iqr(self):
        return self.q3 - self.q1


# ---------------------------------------------------------------------------
# Reading and checking raw.csv
# ---------------------------------------------------------------------------


def expected_measurements():
    """Every (part, algorithm, operation, message_bytes) that raw.csv should contain."""
    for part, spec in PARTS.items():
        for algorithm in spec["algorithms"]:
            for length in AEAD_MESSAGE_LENGTHS if part == "aead" else [0]:
                for operation in spec["operations"]:
                    yield part, algorithm, operation, length


def expected_runs(key):
    part, algorithm, operation, _ = key
    return RSA_KEYGEN_RUNS if algorithm.startswith("RSA-") and operation == "keygen" else RUNS


def load_raw(path):
    """Read raw.csv into {(part, algorithm, operation, message_bytes): {run: nanoseconds}}."""
    measurements = defaultdict(dict)
    problems = []
    with open(path, newline="", encoding="utf-8") as file:
        reader = csv.reader(file)
        header = next(reader, None)
        if header != CSV_HEADER:
            sys.exit(f"{path}: the header should be {','.join(CSV_HEADER)}, not {header}")
        for line, row in enumerate(reader, start=2):
            part, algorithm, operation, message_bytes, run, nanoseconds = row
            key = (part, algorithm, operation, int(message_bytes))
            if int(run) in measurements[key]:
                problems.append(f"line {line}: run {run} of {'/'.join(map(str, key))} appears twice")
            measurements[key][int(run)] = int(nanoseconds)
    return measurements, problems


def check(measurements, problems):
    """Check raw.csv against the spec: every measurement present, with runs 0..N-1."""
    expected = list(expected_measurements())
    for key in expected:
        if key not in measurements:
            problems.append(f"missing: {'/'.join(map(str, key))}")
        elif sorted(measurements[key]) != list(range(expected_runs(key))):
            problems.append(f"{'/'.join(map(str, key))}: runs 0..{len(measurements[key]) - 1} "
                            f"found, but the spec asks for runs 0..{expected_runs(key) - 1}")
    for key in sorted(set(measurements) - set(expected)):
        problems.append(f"not in the spec's tables: {'/'.join(map(str, key))}")
    return problems


def summarise(runs):
    """Median and quartiles of one measurement, warm-up excluded ([Spec] steps 3 and 4)."""
    times = [runs[run] for run in sorted(runs) if run != 0]  # run 0 is the warm-up
    q1, _, q3 = statistics.quantiles(times, n=4)  # the spec's quartiles
    return Summary(len(times), statistics.median(times), q1, q3)


# ---------------------------------------------------------------------------
# Number formatting
# ---------------------------------------------------------------------------


def ms(nanoseconds):
    return nanoseconds / 1_000_000


def three_sig_figs(value):
    """Format to 3 significant figures, keeping trailing zeros: 1.9 -> "1.90", 0.0604 -> "0.0604".

    The spec asks for "times in milliseconds, to two or three significant figures".
    """
    if value == 0:
        return "0"
    rounded = round(value, 2 - math.floor(math.log10(abs(value))))
    # Rounding can carry into the next power of ten (0.09996 -> 0.1), so re-measure.
    decimals = max(0, 2 - math.floor(math.log10(abs(rounded))))
    return f"{rounded:,.{decimals}f}"


def decimal_tick(value, _position=None):
    """Log-axis tick labels as plain numbers (0.01, 0.1, 1, 10, 1,000), as in the spec's Figure 1."""
    if value >= 1:
        return f"{value:,.0f}"
    return f"{value:.{round(-math.log10(value))}f}"


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------


def table(summaries, part):
    """The header and rows of one report table, with times in ms to 3 significant figures."""
    spec = PARTS[part]
    header = ["Algorithm"] + (["Message (B)"] if part == "aead" else [])
    for operation in spec["operations"]:
        header += [f"{operation} median", f"{operation} IQR"]
    rows = []
    for algorithm in spec["algorithms"]:
        for length in AEAD_MESSAGE_LENGTHS if part == "aead" else [0]:
            row = [algorithm] + ([f"{length:,}"] if part == "aead" else [])
            for operation in spec["operations"]:
                summary = summaries.get((part, algorithm, operation, length))
                row += [three_sig_figs(ms(summary.median)), three_sig_figs(ms(summary.iqr))] \
                    if summary else ["n/a", "n/a"]
            rows.append(row)
    return header, rows


def markdown_table(header, rows):
    lines = ["| " + " | ".join(header) + " |",
             "|" + "|".join([":---"] + ["---:"] * (len(header) - 1)) + "|"]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(lines)


def latex_table(summaries, part, caption):
    """A booktabs table shaped like the spec's Table 4 (operation headings over Median / IQR)."""
    spec = PARTS[part]
    header, rows = table(summaries, part)
    lead = 2 if part == "aead" else 1  # columns before the Median/IQR pairs
    groups = " & ".join(rf"\multicolumn{{2}}{{c}}{{\texttt{{{op}}}}}" for op in spec["operations"])
    rules = " ".join(rf"\cmidrule(lr){{{lead + 2 * i + 1}-{lead + 2 * i + 2}}}"
                     for i in range(len(spec["operations"])))
    subheads = " & ".join(["Median & IQR"] * len(spec["operations"]))
    lines = [
        r"\begin{table}[htbp]",
        r"  \centering",
        rf"  \caption{{{caption}}}",
        rf"  \begin{{tabular}}{{l{'r' * (len(header) - 1)}}}",
        r"    \toprule",
        "    " + " & " * lead + groups + r" \\",
        f"    {rules}",
        "    Algorithm & " + ("Message (B) & " if part == "aead" else "") + subheads + r" \\",
        r"    \midrule",
    ]
    for row in rows:
        lines.append("    " + " & ".join([rf"\texttt{{{row[0]}}}"] + row[1:]) + r" \\")
    lines += [r"    \bottomrule", r"  \end{tabular}", r"\end{table}"]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Plots
# ---------------------------------------------------------------------------


def style_axes(axes):
    axes.set_facecolor(SURFACE)
    for side in ("top", "right"):
        axes.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        axes.spines[side].set_color(AXIS_LINE)
    axes.tick_params(which="both", colors=INK_SECONDARY, labelsize=9)
    axes.tick_params(which="both", color=AXIS_LINE)
    axes.set_axisbelow(True)  # gridlines behind the data


def log_time_axis(axis, values, bars=False):
    """A logarithmic time axis in ms, with decade gridlines and plain-number labels."""
    low = 10 ** math.floor(math.log10(min(values)))
    if bars and min(values) / low < 1.5:  # keep the shortest bar visible above the baseline
        low /= 10
    high = 10 ** math.ceil(math.log10(max(values) * 1.5))
    axis.axes.set_yscale("log")
    axis.axes.set_ylim(low, high)
    axis.set_major_locator(LogLocator(base=10, numticks=20))
    axis.set_major_formatter(FuncFormatter(decimal_tick))
    axis.set_minor_locator(LogLocator(base=10, subs=range(2, 10), numticks=20))
    axis.set_minor_formatter(NullFormatter())
    axis.grid(True, which="major", color=GRIDLINE, linewidth=0.8, linestyle="-")


def finish(figure, axes, title, path_stem, legend_inside=False):
    """Title, legend (the spec requires one on every plot) and save as PNG and PDF."""
    legend_style = dict(frameon=False, fontsize=9, labelcolor=INK_SECONDARY, handlelength=1.6)
    if legend_inside:
        axes.set_title(title, loc="left", color=INK, fontsize=11, pad=10)
        axes.legend(loc="upper left", **legend_style)
    else:  # one row above the plot, right-aligned opposite the title
        axes.set_title(title, loc="left", color=INK, fontsize=11, pad=24)
        handles, _ = axes.get_legend_handles_labels()
        axes.legend(loc="lower right", bbox_to_anchor=(1.0, 1.0), ncol=len(handles),
                    columnspacing=1.4, **legend_style)
    for extension in ("png", "pdf"):
        figure.savefig(f"{path_stem}.{extension}", dpi=200, facecolor=SURFACE)
    plt.close(figure)


def plot_bars(summaries, part, label, path_stem):
    """Parts 2 and 3: algorithms along the x-axis, a bar for each operation, log time axis."""
    spec = PARTS[part]
    algorithms, operations = spec["algorithms"], spec["operations"]
    figure, axes = plt.subplots(figsize=(10, 4.8), layout="constrained", facecolor=SURFACE)
    style_axes(axes)

    group = 0.78  # share of each algorithm's slot taken by its bars; the rest is air
    slot = group / len(operations)
    medians = []
    for index, operation in enumerate(operations):
        positions, heights = [], []
        for position, algorithm in enumerate(algorithms):
            summary = summaries.get((part, algorithm, operation, 0))
            if summary:
                positions.append(position - group / 2 + slot * (index + 0.5))
                heights.append(ms(summary.median))
        # Width below the slot leaves a thin white gap between neighbouring bars.
        axes.bar(positions, heights, width=slot * 0.86, color=SERIES[index], label=operation, zorder=2)
        medians += heights
    if not medians:  # nothing of this part in raw.csv (check() has already reported it)
        plt.close(figure)
        return

    log_time_axis(axes.yaxis, medians, bars=True)
    axes.set_xticks(range(len(algorithms)), algorithms)
    axes.xaxis.set_minor_locator(NullLocator())
    axes.set_xlim(-0.6, len(algorithms) - 0.4)
    axes.set_xlabel("Algorithm", color=INK_SECONDARY, fontsize=10)
    axes.set_ylabel("Median time (ms, log scale)", color=INK_SECONDARY, fontsize=10)
    finish(figure, axes, f"{spec['title']} ({label})", path_stem)


def plot_aead(summaries, label, path_stem):
    """Part 4: median encrypt time against message length, one line per algorithm, log-log."""
    figure, axes = plt.subplots(figsize=(8.5, 5.2), layout="constrained", facecolor=SURFACE)
    style_axes(axes)

    medians = []
    for index, algorithm in enumerate(PARTS["aead"]["algorithms"]):
        lengths = [n for n in AEAD_MESSAGE_LENGTHS if ("aead", algorithm, "encrypt", n) in summaries]
        times = [ms(summaries[("aead", algorithm, "encrypt", n)].median) for n in lengths]
        axes.plot(lengths, times, label=algorithm, color=SERIES[index], linewidth=2,
                  marker=MARKERS[index], markersize=7, markeredgecolor=SURFACE, markeredgewidth=1.5,
                  solid_capstyle="round", solid_joinstyle="round", zorder=3)
        medians += times
    if not medians:  # nothing of this part in raw.csv (check() has already reported it)
        plt.close(figure)
        return

    axes.set_xscale("log", base=2)
    axes.xaxis.set_major_locator(FixedLocator(AEAD_MESSAGE_LENGTHS))
    axes.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:,.0f} B"))
    axes.xaxis.set_minor_locator(NullLocator())
    axes.xaxis.grid(True, color=GRIDLINE, linewidth=0.8, linestyle="-")
    axes.set_xlim(AEAD_MESSAGE_LENGTHS[0] / 2, AEAD_MESSAGE_LENGTHS[-1] * 2)
    log_time_axis(axes.yaxis, medians)
    axes.set_xlabel("Message length (bytes, log scale)", color=INK_SECONDARY, fontsize=10)
    axes.set_ylabel("Median encrypt time (ms, log scale)", color=INK_SECONDARY, fontsize=10)
    # Small messages take microseconds, so the upper left is empty: the legend goes there.
    finish(figure, axes, f"Authenticated encryption ({label})", path_stem, legend_inside=True)


# ---------------------------------------------------------------------------
# One run directory
# ---------------------------------------------------------------------------


def run_label(directory):
    name = os.path.basename(os.path.normpath(directory))
    return f"{name}: {ROLES[name]}" if name in ROLES else name


def environment_section(directory):
    """Part 1 details recorded by my_project.py in environment.json, as a Markdown table."""
    path = os.path.join(directory, "environment.json")
    if not os.path.exists(path):
        return "No environment.json found: describe this machine by hand for Part 1.\n"
    with open(path, encoding="utf-8") as file:
        env = json.load(file)
    cores = (f"{env.get('physical_cores') or '?'} physical cores, "
             f"{env.get('logical_cpus') or '?'} logical CPUs")
    rows = [
        ("CPU model", env.get("cpu_model")),
        ("Architecture", env.get("architecture")),
        ("Board", env.get("board")),
        ("Cores", cores),
        ("Memory", env.get("memory")),
        ("Operating system", env.get("os")),
        ("Virtualisation", env.get("virtualisation")),
        ("Power", env.get("power")),
        ("CPU frequency governor", env.get("cpu_frequency_governor")),
        ("Python", env.get("python")),
        ("pyca/cryptography", env.get("cryptography")),
        ("OpenSSL", env.get("openssl")),
        ("Inside a virtual environment", env.get("in_virtual_environment")),
        ("Run started", env.get("started")),
        ("Run duration",
         f"{env['duration_seconds'] / 60:.1f} minutes" if "duration_seconds" in env else None),
    ]
    lines = ["| Detail | Value |", "|:---|:---|"]
    lines += [f"| {name} | {value} |" for name, value in rows if value not in (None, "")]
    return "\n".join(lines) + "\n\nRecorded automatically: check it, and add anything it could not see " \
                              "(for a virtual machine, the hypervisor settings).\n"


def analyse(directory):
    raw_path = os.path.join(directory, "raw.csv")
    measurements, problems = load_raw(raw_path)
    problems = check(measurements, problems)
    # statistics.quantiles() needs at least two values once the warm-up is dropped.
    summaries = {key: summarise(runs) for key, runs in measurements.items() if len(runs) >= 3}
    label = run_label(directory)
    name = os.path.basename(os.path.normpath(directory))

    # summary.csv: full precision, for checking the tables against raw.csv.
    with open(os.path.join(directory, "summary.csv"), "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(["part", "algorithm", "operation", "message_bytes", "runs_used", "median_ns",
                         "q1_ns", "q3_ns", "iqr_ns", "median_ms", "iqr_ms"])
        for key in [k for k in expected_measurements() if k in summaries]:
            s = summaries[key]
            writer.writerow([*key, s.n, s.median, s.q1, s.q3, s.iqr, ms(s.median), ms(s.iqr)])

    # The three plots.
    plot_bars(summaries, "kem", label, os.path.join(directory, "kem"))
    plot_bars(summaries, "signature", label, os.path.join(directory, "signature"))
    plot_aead(summaries, label, os.path.join(directory, "aead"))

    # tables.md and tables.tex.
    rows_total = sum(len(runs) for runs in measurements.values())
    method = ("Computed by `analyse_results.py` from `raw.csv`. Run 0, the warm-up, is left out. "
              "Each cell is the median or the interquartile range (IQR = Q3 - Q1, with the quartiles "
              "from Python's `statistics.quantiles(n=4)`) of the remaining 100 runs (20 for RSA key "
              "generation). Times are in milliseconds, to 3 significant figures.")
    markdown = [f"# CryptoBench results: {label}", "", method, "",
                f"Data check: {len(measurements)} measurements and {rows_total} timed runs in raw.csv; "
                + (f"{len(problems)} problem(s), listed at the end." if problems
                   else "complete, as the spec requires."), "",
                "## Environment" + {"run-1": " (Part 1)", "run-2": " (Parts 1 and 5)"}.get(name, ""), "",
                environment_section(directory)]
    latex = [f"% CryptoBench tables for {label}, generated by analyse_results.py from raw.csv.",
             "% Needs \\usepackage{booktabs} in the preamble.", ""]
    for part, spec in PARTS.items():
        # The spec's layout: run-1 feeds Parts 2-4 and run-2 (second environment) feeds Part 5.
        report_part = {"run-1": f" (Part {spec['report_part']})",
                       "run-2": " (Part 5: second environment)"}.get(name, "")
        caption = f"{spec['title']} ({label}): median and IQR in milliseconds"
        header, rows = table(summaries, part)
        markdown += [f"## {spec['title']}{report_part}", "", f"![{spec['title']}]({part}.png)", "",
                     f"Table: {caption}.", "", markdown_table(header, rows), ""]
        latex += [latex_table(summaries, part, caption.replace("_", r"\_") + "."), ""]
    if problems:
        markdown += ["## Problems found in raw.csv", ""] + [f"- {p}" for p in problems] + [""]
    with open(os.path.join(directory, "tables.md"), "w", encoding="utf-8") as file:
        file.write("\n".join(markdown))
    with open(os.path.join(directory, "tables.tex"), "w", encoding="utf-8") as file:
        file.write("\n".join(latex))

    print(f"{directory}: {len(measurements)} measurements, {rows_total} timed runs -> "
          "tables.md, tables.tex, summary.csv, kem/signature/aead .png and .pdf")
    for problem in problems[:10]:
        print(f"  warning: {problem}")
    if len(problems) > 10:
        print(f"  ... and {len(problems) - 10} more problem(s), listed in tables.md")
    return summaries


# ---------------------------------------------------------------------------
# Comparing runs (Part 6: "what the second environment changed")
# ---------------------------------------------------------------------------


def write_comparison(directories, all_summaries):
    base_dir, base = directories[0], all_summaries[0]
    out_path = os.path.join(os.path.dirname(os.path.normpath(base_dir)) or ".", "comparison.md")
    base_label = run_label(base_dir)
    lines = ["# CryptoBench: comparison of runs", "",
             f"Each ratio is a median from the named run divided by the same median from {base_label} "
             "(above 1 means slower than the first run). Medians are in milliseconds, to 3 significant "
             "figures. The geometric mean summarises the ratios of a whole part.", ""]
    for other_dir, other in zip(directories[1:], all_summaries[1:]):
        other_label = run_label(other_dir)
        lines += [f"## {other_label} compared with {base_label}", ""]
        for part, spec in PARTS.items():
            lines += [f"### {spec['title']}", "",
                      "| Algorithm | Operation | " + ("Message (B) | " if part == "aead" else "")
                      + f"{base_label} (ms) | {other_label} (ms) | Ratio |",
                      "|:---|:---|" + ("---:|" if part == "aead" else "") + "---:|---:|---:|"]
            ratios = []
            for key in expected_measurements():
                if key[0] != part or key not in base or key not in other:
                    continue
                ratio = other[key].median / base[key].median
                ratios.append(ratio)
                length = f"{key[3]:,} | " if part == "aead" else ""
                lines.append(f"| {key[1]} | {key[2]} | {length}{three_sig_figs(ms(base[key].median))} | "
                             f"{three_sig_figs(ms(other[key].median))} | {ratio:.2f} |")
            if ratios:
                geometric_mean = math.exp(statistics.fmean(math.log(r) for r in ratios))
                lines += ["", f"Geometric mean ratio for {spec['title'].lower()}: {geometric_mean:.2f} "
                              f"(range {min(ratios):.2f} to {max(ratios):.2f})."]
            lines.append("")
    with open(out_path, "w", encoding="utf-8") as file:
        file.write("\n".join(lines))
    print(f"Comparison of {len(directories)} runs -> {out_path}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Make the report's tables and plots from raw.csv.")
    parser.add_argument("directories", nargs="*",
                        help="run directories holding raw.csv (default: every results/*/ that has one)")
    directories = parser.parse_args(argv).directories or sorted(
        os.path.dirname(path) for path in glob.glob(os.path.join("results", "*", "raw.csv")))
    if not directories:
        sys.exit("No raw.csv found. Run 'python my_project.py results/run-1' first.")
    for directory in directories:
        if not os.path.exists(os.path.join(directory, "raw.csv")):
            sys.exit(f"{directory} has no raw.csv")

    all_summaries = [analyse(directory) for directory in directories]
    if len(directories) > 1:
        write_comparison(directories, all_summaries)
    return 0


if __name__ == "__main__":
    sys.exit(main())
