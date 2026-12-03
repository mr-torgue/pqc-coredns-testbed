"""
Helpers to retrieve RIPE Atlas measurement metadata and results.

Instead of blindly waiting for results, use wait_for_results(): it polls the
measurement status and only fetches results once the measurement is finished
(or the expected number of probe results is available).
"""

import argparse
import json
import os
import time
import base64
import dns.flags
import dns.message
import dns.rcode
import pandas as pd
from dotenv import load_dotenv

from ripe.atlas.cousteau import (
  AtlasLatestRequest,
  AtlasRequest,
  AtlasResultsRequest,
  Measurement
)

load_dotenv()
ATLAS_API_KEY = os.getenv("ATLAS_API_KEY")

# Atlas measurement status ids / names that will not produce any more results
# (0 Specified, 1 Scheduled, 2 Ongoing are still active; see
# https://atlas.ripe.net/docs/apis/rest-api-reference/#measurements)
FINISHED_STATUS_IDS = {4, 5, 6, 7, 8}
FINISHED_STATUSES = {"stopped", "forced to stop", "no suitable probes", "failed",
                     "archived", "denied", "canceled", "cancelled"}
# statuses meaning the measurement could not run at all
FAILED_STATUSES = {"no suitable probes", "failed", "denied", "canceled", "cancelled"}

'''
writes the file to a CSV
'''
def save_to_csv(csv, timestamp, label, strategy, algorithm, directory="."):
    filename = ""
    if label != "":
        filename = "%s%s-" % (filename, label)
    if strategy != "":
        filename = "%s%s-" % (filename, strategy)
    if algorithm != "":
        filename = "%s%s-" % (filename, algorithm)
    filename = "%s%s.csv" % (filename, timestamp)
    path = os.path.join(directory, filename)
    with open(path, 'w') as f:
        f.write(csv)
    return path

'''
parses the description, which should be in format [Hydra DNS] {"algorithm": x, "strategy": y, "label": z}
'''
def parse_description(description):
    algorithm = ""
    strategy = ""
    label = ""

    json_start = description.find('{')
    json_end = description.rfind('}') + 1
    if json_start != -1 and json_end != -1:
        json_str = description[json_start:json_end]
        try:
            metadata = json.loads(json_str)
            algorithm = metadata.get("algorithm", "")
            strategy = metadata.get("strategy", "")
            label = metadata.get("label", "")
        except json.JSONDecodeError:
            pass

    return algorithm, strategy, label

'''
parses the abuf if available so that we know the domain name and rcode
'''
def parse_dns_message(encoded_msg):
    # rows of failed queries (timeouts etc.) have no abuf (NaN)
    if not isinstance(encoded_msg, str) or not encoded_msg:
        return None, None, None
    try:
        binary_msg = base64.b64decode(encoded_msg)
        msg = dns.message.from_wire(binary_msg)
        qname = msg.question[0].name.to_text() if msg.question else None
        rcode = dns.rcode.to_text(msg.rcode())
        tc = bool(msg.flags & dns.flags.TC)
        return qname, rcode, tc
    except Exception as e:
        print(f"Error parsing message: {e}")
        return None, None, None

'''
GET /api/v2/measurements/{msm_id}/ and return the measurement dict (or None)
'''
def get_measurement(msm_id, key=None, with_probes=False):
    # the Atlas API has no "probes_count" field: the number of probes is in
    # probes_requested / probes_scheduled / participant_count, and the probe
    # id list is only returned when explicitly asked for via
    # ?optional_fields=probes
    request = AtlasRequest(**{"url_path": "/api/v2/measurements/%d/" % int(msm_id),
                              "key": key or ATLAS_API_KEY})
    params = {"optional_fields": "probes"} if with_probes else {}
    (is_success, response) = request.get(**params)
    if is_success and isinstance(response, dict):
        return response
    print("Failed to fetch measurement %s" % (msm_id))
    return None

'''
returns the status name of a measurement (e.g. "Ongoing", "Stopped") or None
'''
def get_measurement_status(msm_id):
    measurement = get_measurement(msm_id)
    if measurement is None:
        return None
    return status_name(measurement)

def status_name(measurement):
    status = measurement.get("status")
    if isinstance(status, dict):
        return status.get("name", "") or ""
    return str(status) if status is not None else ""

def status_is_finished(measurement):
    status = measurement.get("status")
    if isinstance(status, dict) and status.get("id") in FINISHED_STATUS_IDS:
        return True
    return status_name(measurement).lower() in FINISHED_STATUSES

'''
True once the measurement will not produce more results
'''
def is_measurement_finished(msm_id):
    measurement = get_measurement(msm_id)
    if measurement is None:
        return False
    return status_is_finished(measurement)

'''
probe ids from a measurement object fetched with optional_fields=probes
'''
def probe_ids_of(measurement):
    ids = []
    for p in (measurement or {}).get("probes") or []:
        if isinstance(p, dict):
            p = p.get("id")
        if p is not None:
            ids.append(int(p))
    return ids

'''
number of probes Atlas scheduled for a measurement (0 if unknown yet)
'''
def scheduled_probe_count(measurement):
    if not measurement:
        return 0
    for field in ("probes_scheduled", "participant_count"):
        value = measurement.get(field)
        if value:
            return int(value)
    return len(probe_ids_of(measurement))

'''
number of probes assigned to a measurement (0 if unknown)
'''
def get_assigned_probe_count(msm_id):
    return scheduled_probe_count(get_measurement(msm_id, with_probes=True))

'''
poll the measurement status until it is finished or the timeout expires
returns True if the measurement is finished
'''
def wait_for_measurement_finished(msm_id, timeout=3600, poll_interval=15, verbose=True):
    deadline = time.time() + timeout
    while time.time() < deadline:
        measurement = get_measurement(msm_id)
        status = status_name(measurement) if measurement is not None else None
        if status is None:
            if verbose:
                print("Could not fetch status of measurement %s, retrying..." % (msm_id))
        elif status_is_finished(measurement):
            if verbose:
                print("Measurement %s is finished (status: %s)" % (msm_id, status))
            return True
        elif verbose:
            print("Measurement %s status: %s, waiting %ds..." % (msm_id, status, poll_interval))
        time.sleep(poll_interval)
    if verbose:
        print("Timeout after %ds waiting for measurement %s to finish" % (timeout, msm_id))
    return False

'''
fetch all results of a measurement (optionally limited to start/stop/probes)
returns a list of result dicts (empty list if none available yet)
'''
def fetch_results(msm_id, start=None, stop=None, probe_ids=None):
    kwargs = {"msm_id": msm_id, "key": ATLAS_API_KEY}
    if start is not None:
        kwargs["start"] = start
    if stop is not None:
        kwargs["stop"] = stop
    if probe_ids is not None:
        kwargs["probe_ids"] = probe_ids
    (is_success, results) = AtlasResultsRequest(**kwargs).create()
    if not is_success:
        print("Could not fetch results for measurement %s" % (msm_id))
        return []
    return results or []

'''
turn a list of raw atlas results into a dataframe with qname/rcode/metadata columns
'''
def results_to_dataframe(results, label="", algorithm="", strategy=""):
    df = pd.DataFrame(pd.json_normalize(results))
    if "result.abuf" in df.columns:
        parsed = df["result.abuf"].apply(parse_dns_message)
        df["qname"] = [p[0] for p in parsed]
        df["rcode"] = [p[1] for p in parsed]
        df["tc"] = [p[2] for p in parsed]
    if algorithm != "":
        df = df.assign(algorithm=algorithm)
    if strategy != "":
        df = df.assign(strategy=strategy)
    if label != "":
        df = df.assign(label=label)
    return df

'''
Poll until the results of a measurement are available, then return them as a
dataframe. A measurement counts as "available" when it is finished and has
results, or when at least `expected_results` results have arrived (useful
while a measurement is still ongoing). Retries within `timeout` seconds.
Returns None on timeout.
'''
def wait_for_results(msm_id, label="", algorithm="", strategy="",
                     expected_results=0, timeout=3600, poll_interval=30, verbose=True):
    deadline = time.time() + timeout
    while time.time() < deadline:
        results = fetch_results(msm_id)
        measurement = get_measurement(msm_id)
        finished = measurement is not None and status_is_finished(measurement)
        if finished and not results and status_name(measurement).lower() in FAILED_STATUSES:
            print("Measurement %s ended with status '%s' without results" % (
                msm_id, status_name(measurement)))
            return None
        if results and (finished or (expected_results and len(results) >= expected_results)):
            if verbose:
                print("Measurement %s: %d results available (finished=%s)" % (msm_id, len(results), finished))
            return results_to_dataframe(results, label, algorithm, strategy)
        if verbose:
            print("Measurement %s: %d results so far (finished=%s), waiting %ds..." % (
                msm_id, len(results), finished, poll_interval))
        time.sleep(poll_interval)
    if verbose:
        print("Timeout after %ds waiting for results of measurement %s" % (timeout, msm_id))
    return None

'''
Our experiments can consist of multiple measurements.
We assume that all measurements with the same label belong to the same experiment.
Return dataframe for measurements and results.
'''
def get_results_from_label(label, write_to_csv=True):
    kwargs = {
        "description__contains": f"\"label\": \"{label}\"",
        "mine": True,
        "page_size": 500,
    }
    url_path = "/api/v2/measurements/"
    request = AtlasRequest(**{"url_path": url_path, "key": ATLAS_API_KEY})
    (is_success, response) = request.get(**kwargs)
    if not is_success:
        print("Failed to fetch measurements for label %s: %s" % (label, response))
        return (None, None)
    results = response["results"]
    print("Found %d measurements for label %s" % (response["count"], label))
    if results == []:
        print("No results for label %s!" % (label))
        return (None, None)
    else:
        df_measurements = pd.DataFrame(pd.json_normalize(results))
        df_measurements = df_measurements.assign(label="%s" % (label))
        ids = df_measurements["id"].astype(int).tolist()
        return get_results(ids)

'''
gets the measurement information for given ids
'''
def get_measurements_with_metadata(ids, label):
    # the list filter is id__in (a plain "id" filter only takes one value)
    kwargs = {
        "id__in": ",".join([str(x) for x in ids]),
        "page_size": max(len(ids), 1),
    }
    url_path = "/api/v2/measurements/"
    request = AtlasRequest(**{"url_path": url_path, "key": ATLAS_API_KEY})
    (is_success, response) = request.get(**kwargs)
    if is_success:
        results = response["results"]
        if results == []:
            print("No results for ids %s!" % (ids))
            return None
        elif len(ids) != response["count"]:
            print("len(ids) (%d) != response[\"count\"] (%d)" % (len(ids), response["count"]))
            return None
        print("Found %d results for ids %s" % (response["count"], ids))
        df = pd.DataFrame(pd.json_normalize(results))
        df = df.assign(label="%s" % (label))
        return df
    else:
        print("Failed to fetch results")
        return None

'''
same as get_results, but this time we already know the metadata
assumption: all ids have the same label, algorithm, and strategy
waits (with polling) until each measurement has results, then concatenates them
'''
def get_results_with_metadata(ids, label, algorithm, strategy,
                              timeout=3600, poll_interval=30):
    dfs = []
    df_measurements = get_measurements_with_metadata(ids, label)
    if df_measurements is None:
        print("Could not find measurements")
        return (None, None)

    for msm_id in ids:
        expected = get_assigned_probe_count(msm_id)
        df = wait_for_results(msm_id, label=label, algorithm=algorithm,
                              strategy=strategy, expected_results=expected,
                              timeout=timeout, poll_interval=poll_interval)
        if df is None:
            print("No results for id %d!" % (msm_id))
            return (df_measurements, None)
        dfs.append(df)
    if dfs != []:
        df_results = pd.concat([x for x in dfs], ignore_index=True)
        return (df_measurements, df_results)
    else:
        print("No results!")
        return (df_measurements, None)

'''
get all the results based on the measurements specified in ids
only works if the description contains a json part with {"algorithm": x, "strategy": y, "label": z}
outputs as a single CSV (no label, strategy, or algorithm)
'''
def get_results(ids, wait=True, timeout=3600, poll_interval=30):
    dfs = []
    df_measurements = get_measurements_with_metadata(ids, "")
    if df_measurements is None:
        print("Could not find measurements")
        return (None, None)
    for msm_id in ids:
        measurement = Measurement(id=msm_id, key=ATLAS_API_KEY)
        algorithm, strategy, label = parse_description(measurement.description)
        if algorithm == "" and strategy == "" and label == "":
            print("Warning: no {\"algorithm\", \"strategy\", \"label\"} json in the description of %d" % msm_id)
        if wait:
            expected = get_assigned_probe_count(msm_id)
            df = wait_for_results(msm_id, label=label, algorithm=algorithm,
                                  strategy=strategy, expected_results=expected,
                                  timeout=timeout, poll_interval=poll_interval)
        else:
            is_success, results = AtlasLatestRequest(**{"msm_id": msm_id}).create()
            if not is_success or results == []:
                print("No results for id %d!" % (msm_id))
                continue
            df = results_to_dataframe(results, label, algorithm, strategy)
        if df is None:
            continue
        dfs.append(df)
    if dfs != []:
        df_results = pd.concat([x for x in dfs], ignore_index=True)
        return (df_measurements, df_results)
    else:
        print("No results!")
        return (df_measurements, None)

def main():
    parser = argparse.ArgumentParser(description='Fetch and save Atlas measurement results.')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('-i', '--ids', type=str, help='Comma-separated list of Measurement IDs to fetch results for')
    group.add_argument('-l', '--label', type=str, help='Label to fetch results for')
    parser.add_argument('-c', '--csv', action='store_true', default=True, help='Save the results as CSV')
    parser.add_argument('--no-wait', action='store_true', help='Do not poll until results are available, fetch latest only')
    parser.add_argument('--timeout', type=int, default=3600, help='Max seconds to wait for results per measurement (default: 3600)')
    parser.add_argument('--poll-interval', type=int, default=30, help='Seconds between polls (default: 30)')
    args = parser.parse_args()

    timestamp = pd.Timestamp.now().strftime("%Y-%m-%d_%H-%M-%S")
    label = ""
    algorithm = ""
    strategy = ""
    wait = not args.no_wait
    if args.ids:
        ids = [int(x.strip()) for x in args.ids.split(",")]
        (df_measurements, df_results) = get_results(ids, wait=wait, timeout=args.timeout, poll_interval=args.poll_interval)
    else:
        (df_measurements, df_results) = get_results_from_label(args.label, args.csv)
        label = args.label

    if df_measurements is not None and args.csv:
        print("Collected measurement metadata, writing to csv file...")
        csv = df_measurements.to_csv(index=False)
        save_to_csv(csv, timestamp, "measurements-%s" % label, strategy, algorithm)
    if df_results is not None and args.csv:
        print("Collected results, writing to csv file...")
        csv = df_results.to_csv(index=False)
        save_to_csv(csv, timestamp, label, strategy, algorithm)

if __name__ == "__main__":
    main()
