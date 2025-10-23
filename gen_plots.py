import json
import os



def extract_metrics_from_log(file_path, tag="elapsed"):
    config = (0,0,0)
    metrics = []
    
    with open(file_path, 'r', encoding="utf-8") as f:
        for line in f:
            json_line = json.loads(line)
            if "db_size" in json_line:
                config = (json_line["db_size"], json_line["block_size"], json_line["max_clients"])
            if f"{tag}" in json_line:
                label = json_line.get("label", "unknown")
                if "owner" in json_line and label == "client_block_update":
                    label = "owner_block_update"
                metrics.append((label, json_line[f"{tag}"]))
    return config, metrics

results = {}
results_bytes = {}

# go through every folder in 
folder="results/"
for subfolder in os.listdir(folder):
    subfolder_path = os.path.join(folder, subfolder)
    results[subfolder] = {}
    results_bytes[subfolder] = {}
    if os.path.isdir(subfolder_path):
        # process each subfolder
        files = os.listdir(subfolder_path)
        #ends with .log
        log_files = [f for f in files if f.endswith(".log")]
        for log_file in log_files:
            if "owner" in log_file:
                continue
            config, metrics = extract_metrics_from_log(os.path.join(subfolder_path, log_file))
            config_bytes, metrics_bytes = extract_metrics_from_log(os.path.join(subfolder_path, log_file), tag="size_bytes")

            if results[subfolder].get(config) is None:
                results[subfolder][config] = []
            results[subfolder][config].extend(metrics)
            if results_bytes[subfolder].get(config_bytes) is None:
                results_bytes[subfolder][config_bytes] = []
            results_bytes[subfolder][config_bytes].extend(metrics_bytes)


# generate three graphs one for db size variation. block_size variation and max_clients variation

import matplotlib.pyplot as plt
import numpy as np


# Prepare data for plotting
db_sizes = set()
block_sizes = set()
max_clients = set()
labels = set()

default_config = (1<<30, 1<<12, 100)

for config, metrics in results["BN254"].items():
    db_sizes.add(config[0])
    block_sizes.add(config[1])
    max_clients.add(config[2])
    for label, elapsed in metrics:
        labels.add(label)


db_sizes = sorted(db_sizes)
block_sizes = sorted(block_sizes)
max_clients = sorted(max_clients)
import pandas as pd
import shutil

def get_metric(config_idx, label, varying_idx, varying_values, values, fn= lambda x: pd.to_timedelta(x).total_seconds(), ignore_first=False):
    data = []
    for v in varying_values:
        
        for config, metrics in values:
            config_list = list(config)

            if config_list[varying_idx] == v and all(config_list[i] == default_config[i] for i in range(3) if i != varying_idx):
                elapsed_times = [fn(elapsed) for l, elapsed in metrics if l == label]
                elaps = [el for l, el in metrics if l == label]
                for i, elapsed in enumerate(elapsed_times):
                    if elapsed is None:
                        print(f"Warning: Could not parse elapsed time '{elaps[i]}' in label '{label}' for config {config}")
                        print(f"Warning: Could not parse elapsed time '{elapsed}' in label '{label}' for config {config}")
                if ignore_first and elapsed_times:
                    if label == "pm_response_size":
                        print(f"Ignore first for pm_response_size: {elapsed_times} for config {config}")

                    elapsed_times = elapsed_times[1:]
                if elapsed_times:
                    avg = sum(elapsed_times) / len(elapsed_times)
                    data.append((v, avg))
                break
    data.sort()
    return [x[0] for x in data], [x[1] for x in data]

def format_bytes(x, pos=None):
    """Convert integer bytes to human-readable format for x-axis."""
    if x >= 1 << 30:
        return f"{x / (1 << 30):.0f}GB"
    elif x >= 1 << 20:
        return f"{x / (1 << 20):.0f}MB"
    elif x >= 1 << 10:
        return f"{x / (1 << 10):.0f}KB"
    else:
        return f"{x}B"
    
import matplotlib.ticker as mticker



linestyles = ['-', '--', ':'] 
markers = ['o', 's', '^']
colors = ['red', 'blue', 'green'] 

def plot_graph(results, curves, metrics, var_idx, xlabel, ylabel, file_name, useColorForMetric=False, linestyles=linestyles, colors=colors, markers=markers, ignore_first_point=False, yformatter=None, useMinorTicks=True, fn=lambda x: pd.to_timedelta(x).total_seconds()):
    plt.figure(figsize=(8,6))
    ax = plt.gca()
    if useMinorTicks:
        # Major ticks are your main labels (5,10,15,...)
        ax.yaxis.set_major_locator(mticker.MultipleLocator(5))

        # Minor ticks are the small lines in between
        ax.yaxis.set_minor_locator(mticker.MultipleLocator(1))  # small ticks every 1 unit

    for curve_idx, curve in enumerate(curves):
        for metric_idx, metric in enumerate(metrics):
            x, y = get_metric(var_idx, metric, var_idx, 
                              db_sizes if var_idx == 0 else block_sizes if var_idx == 1 else max_clients, 
                              results[curve].items(), 
                              ignore_first=ignore_first_point,
                              fn=fn)
            plt.plot(range(len(x)), y,
                        color=colors[curve_idx] if not useColorForMetric else colors[metric_idx], linestyle=linestyles[metric_idx], marker=markers[metric_idx], label=f"{curve} {metric}")
            x_labels = [format_bytes(v) if var_idx != 2 else str(v) for v in x] 
            plt.xticks(range(len(x_labels)), x_labels)
    
    ax.set_ylim(bottom=0)  # or whatever your min should be
    if yformatter is not None:
        plt.gca().yaxis.set_major_formatter(mticker.FuncFormatter(lambda x, pos: yformatter(x)))
    plt.xlabel(xlabel)
    plt.ylabel(ylabel)
    plt.legend()
    plt.tight_layout()
    plt.savefig(file_name)
    plt.close()

# Plot for variation
for i, curves in enumerate([("plots",["BN254", "BLS12-381"]),("plots_pm",["BN254_PM", "BLS12-381_PM"])]):
    ignore_first = True
    print(f"Plotting for curves: {curves} with ignore_first={ignore_first}")
    plot_graph(
        results=results,
        curves=curves[1],
        metrics=["client_access", "client_side_access", "server_write"],
        var_idx=0,
        xlabel="DB Size",
        ylabel="Elapsed Time (s)",
        file_name='db_size_variation.pdf',
        ignore_first_point=ignore_first
    )

    plot_graph(
        results=results,
        curves=curves[1],
        metrics=["client_access", "client_side_access", "server_write"],
        var_idx=1,
        xlabel="Block Size",
        ylabel="Elapsed Time (s)",
        file_name='block_size_variation.pdf',
        ignore_first_point=ignore_first
    )

    plot_graph(
        results=results,
        curves=curves[1],
        metrics=["client_access", "client_side_access", "server_write"],
        var_idx=2,
        xlabel="Max Clients",
        ylabel="Elapsed Time (s)",
        file_name='max_clients_variation.pdf',
        ignore_first_point=ignore_first
    )

    # Byte size plots
    plot_graph(
        results=results_bytes,
        curves=curves[1],
        metrics=["pm_response_size", "read_response_size", "write_request_size"],
        var_idx=0,
        xlabel="DB Size",
        ylabel="Bytes Sent",
        file_name='bytes_sent_db_size_variation.pdf',
        useMinorTicks=False,
        fn=lambda x: x,  # No conversion needed for bytes,
        yformatter=format_bytes,
        ignore_first_point=ignore_first
    )




    # PROFILING


    relevant_labels = [
    "client_access", "client_side_access", "server_write",
    "client_online_get_pm", "client_online_read", "client_online_write",
    "client_shuffle", "client_full_gen_proof", "client_pm_decrypt",
    ]
    plot_graph(
        results=results,
        curves=curves[1][1:],
        linestyles=['-', "-", "-",
                    '--', '--', '--',
                    '-', '-', '-'
                    ],
        colors=['red', 'blue', 'green',
                'purple', 'orange', 'brown',
                'cyan', 'gray', 'olive'
                ],
        markers=['o', 'o', 'o',
                    'o', 'o', 'o',
                    'o', 'o', 'o',
                    ],
        useColorForMetric=True,
        metrics=relevant_labels,
        var_idx=0,
        xlabel="DB Size",
        ylabel="Elapsed Time (s)",
        file_name='profiling_db_size_variation.pdf',
        ignore_first_point=ignore_first
    )
    plot_graph(
        results=results,
        curves=curves[1][1:],
        linestyles=['-', "-", "-",
                    '--', '--', '--',
                    '-', '-', '-'
                    ],
        colors=['red', 'blue', 'green',
                'purple', 'orange', 'brown',
                'cyan', 'gray', 'olive'
                ],
        markers=['o', 'o', 'o',
                    'o', 'o', 'o',
                    'o', 'o', 'o',
                    ],
        useColorForMetric=True,
        metrics=relevant_labels,
        var_idx=1,
        xlabel="Block Size",
        ylabel="Elapsed Time (s)",
        file_name='profiling_block_size_variation.pdf',
        ignore_first_point=ignore_first
    )
    plot_graph(
        results=results,
        curves=curves[1][1:],
        linestyles=['-', "-", "-",
                    '--', '--', '--',
                    '-', '-', '-'
                    ],
        colors=['red', 'blue', 'green',
                'purple', 'orange', 'brown',
                'cyan', 'gray', 'olive'
                ],
        markers=['o', 'o', 'o',
                    'o', 'o', 'o',
                    'o', 'o', 'o',
                    ],
        useColorForMetric=True,
        metrics=relevant_labels,
        var_idx=2,
        xlabel="Max Clients",
        ylabel="Elapsed Time (s)",
        file_name='profiling_max_clients_variation.pdf',
        ignore_first_point=ignore_first
    )
    # move to folder~
    dirname = "results/" + curves[0]
    # clean if exists


    os.makedirs(dirname, exist_ok=True)
    shutil.move('db_size_variation.pdf', f'{dirname}/db_size_variation.pdf')
    shutil.move('block_size_variation.pdf', f'{dirname}/block_size_variation.pdf')
    shutil.move('max_clients_variation.pdf', f'{dirname}/max_clients_variation.pdf')
    shutil.move('bytes_sent_db_size_variation.pdf', f'{dirname}/bytes_sent_db_size_variation.pdf')
    shutil.move('profiling_db_size_variation.pdf', f'{dirname}/profiling_db_size_variation.pdf')
    shutil.move('profiling_block_size_variation.pdf', f'{dirname}/profiling_block_size_variation.pdf')
    shutil.move('profiling_max_clients_variation.pdf', f'{dirname}/profiling_max_clients_variation.pdf')

x, y = get_metric(0, "client_pm_decrypt", 0, db_sizes, results["BN254_PM"].items())
print(x, y)
# SIMulation

results = {}
# go through every folder in 
folder="results/BN254/SIM/"
if os.path.isdir(folder):
    results["BN254"] = {}
    # process each subfolder
    files = os.listdir(folder)
    #ends with .log
    log_files = [f for f in files if f.endswith(".log")]
    for log_file in log_files:
        config, metrics = extract_metrics_from_log(os.path.join(folder, log_file))
        if results["BN254"].get(config) is None:
            results["BN254"][config] = []
        results["BN254"][config].extend(metrics)
db_sizes = set()
block_sizes = set()
max_clients = set()
labels = set()
for config, metrics in results["BN254"].items():
    db_sizes.add(config[0])
    block_sizes.add(config[1])
    max_clients.add(config[2])
    for label, elapsed in metrics:
        labels.add(label)
    


# Plot for db_size variation
plt.figure(figsize=(8,6))


x, y = get_metric(0, "assignment_generation", 0, db_sizes, results["BN254"].items())
plt.plot(range(len(x)), y,
            color="blue", linestyle=linestyles[0], marker=markers[0], label=f"BN254 assignment_generation")

x, y = get_metric(0, "proof_generation", 0, db_sizes, results["BN254"].items())
plt.plot(range(len(x)), y,
            color="blue", linestyle=linestyles[1], marker=markers[1], label=f"BN254 proof_generation")

# x, y = get_metric(0, "proof_verification", 0, db_sizes, results["BN254"].items(), ignore_first=curve_idx==0)
# print(x, y)
# plt.plot(range(len(x)), y,
#             color=colors[curve_idx], linestyle=linestyles[2], marker=markers[2], label=f"{curve} proof_verification")
x_labels = [format_bytes(v) for v in x] 
plt.xticks(range(len(x_labels)), x_labels)

plt.xlabel('DB Size')
plt.ylabel('Elapsed Time')
plt.title('Simulation on BN254 with varying DB Size')
plt.legend()
plt.tight_layout()
plt.savefig('simulation_bn254_db_size.pdf')
plt.close()

