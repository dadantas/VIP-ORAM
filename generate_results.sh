#!/bin/bash


# This script generates the results for the ORAM proof.
setup_path="cmd/tool/main.go"
client_path="cmd/client/main.go"
server_path="cmd/server/main.go"
owner_path="cmd/owner/main.go"



# Exponent for bloks of 8kB
# From 1 MB to 1 GB
accesses=10

# Update according to your server and Go installation
go="/usr/bin/go"
sgo="/usr/local/go/bin/go"
server_addr="localhost" # SWAP WITH YOUR SERVER ADDRESS
server_user="" # SWAP WITH YOUR SERVER USERNAME
remote_dir="vip-oram/" # SWAP WITH YOUR REMOTE DIRECTORY


setup() {
    echo "Setting up the environment..."
    # Ensure the necessary directories exist
    if [ -z "$1" ]; then
        db_size=""
    else
        db_size="-db=$1"
    fi
    if [ -z "$2" ]; then
        block_size=""
    else
        block_size="-b=$2"
    fi
    if [ -z "$3" ]; then
        max_clients=""
    else
        max_clients="-maxClients=$3"
    fi
    echo "Running setup with DB size: $db_size, Block size: $block_size, Max clients: $max_clients"
    $go run "$setup_path" $db_size $block_size $max_clients || {
        echo "Failed to run setup script."
        exit 1
    }
    echo "Setup completed successfully."


    # send to server
    echo "Sending config to server..."
    scp "oram_config.json" "$server_user@$server_addr:"$remote_dir"oram_config.json" || {
        echo "Failed to send oram_config.json to server."
        exit 1
    }


    echo "Sending starter oram to server..."
        scp "starter.bin" "$server_user@$server_addr:"$remote_dir"starter.bin" || {
        echo "Failed to send starter.bin to server."
        exit 1
    }

    echo "Sending zk circuit and zk verifying key to server..."
        scp "evict.ccs" "$server_user@$server_addr:"$remote_dir"evict.ccs" || {
        echo "Failed to send evict.ccs to server."
        exit 1
    }
        scp "evict.vk" "$server_user@$server_addr:"$remote_dir"evict.vk" || {
        echo "Failed to send evict.vk to server."
        exit 1
    }

}


run_server() {
    echo "Starting the ORAM server..."
    current_branch=$(git rev-parse --abbrev-ref HEAD)
    ssh "$server_user@$server_addr" "nohup bash -c 'cd $remote_dir && git checkout $current_branch && $sgo run $server_path'  > /tmp/vp_oram_server.log 2>&1 &"
}

wait_for_server() {
    echo "Waiting for ORAM server to open port 12345..."
    for i in {1..60}; do
        if nc -z "$server_addr" 12345; then
            echo "✅ ORAM server is up!"
            return 0
        fi
        sleep 1
    done
    echo "❌ Timed out waiting for ORAM server to start on port 12345"
    return 1
}


kill_server() {
    ssh "$server_user@$server_addr" '
        pid=$(lsof -ti :12345)
        if [ -n "$pid" ]; then
            echo "Killing process $pid on port 12345"
            kill -SIGINT "$pid"
        else
            echo "No process found on port 12345"
        fi
    '
}


run_owner() { # Give permissions
    echo "Giving Permissions to the clients..."
    $go run "$owner_path" "-ip=$server_addr" "-auto=$accesses"|| {
        echo "Failed to run owner script."
        exit 1
    }
    echo "Permissions granted successfully."
}

run_client() {
    echo "Starting the ORAM client with id 1..."
    $go run "$client_path" "-id=1" "-ip=$server_addr" "-auto=$accesses" || {
        echo "Failed to run client script."
        exit 1
    }
}


# FIRST RUN: VARY DB SIZE
db_sizes=(20 21 21 22 23 24 25 26 27 28 29 30) # Exponent for blocks of 8kB from 1 MB to 1 GB
kill_server
for db_size in "${db_sizes[@]}"; do
    echo "Running setup with DB size: $db_size"
    setup "$db_size"
    run_server
    wait_for_server || {
        echo "Server did not start in time. Skipping this run."
        continue
    }
    run_owner
    run_client
    sleep 5
    kill_server

    rm -f oram_config.gob starter.bin evict.ccs evict.vk evict.pk oram.key accessControl.key
    echo "Cleanup completed."
    echo "----------------------------------------"
done


# SECOND RUN: VARY BLOCK SIZE
kill_server
block_sizes=(10 11 13 14 15 16) # from 1kB to 64kB for a db of size 1GB

for block_size in "${block_sizes[@]}"; do
    echo "Running setup with Block size: $block_size"
    setup "" "$block_size"
    run_server
    wait_for_server || {
        echo "Server did not start in time. Skipping this run."
        kill_server
        continue
    }
    run_owner
    run_client
    sleep 5
    kill_server
done

# THIRD RUN: VARY MAX CLIENTS
 kill_server
max_clients=(100 1000 10000) # from 10 to 10k clients
for max_client in "${max_clients[@]}"; do
    echo "Running setup with Max Clients: $max_client"
    setup "" "" "$max_client"
    run_server
    wait_for_server || {
        echo "Server did not start in time. Skipping this run."
        continue
    }
    run_owner
    run_client
    sleep 5
    kill_server
done