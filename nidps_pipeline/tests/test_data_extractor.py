import tempfile
import unittest
from pathlib import Path

import duckdb
import pandas as pd

from nidps_pipeline.training.data_extractor import _multiplicity_with_weight_query


class DataExtractorTests(unittest.TestCase):
    def test_minority_events_remain_individual_while_majority_duplicates_compress(self):
        rows = []
        for label, src_ip in (
            (2, "198.51.100.1"), (2, "198.51.100.2"),
            (0, "192.0.2.1"), (0, "192.0.2.2"),
        ):
            rows.append({
                "duration_s": 0.1,
                "bytes": "64",
                "packets": "1",
                "tos": 0,
                "proto_tcp": 1,
                "proto_udp": 0,
                "proto_icmp": 0,
                "flag_syn": 1,
                "flag_ack": 0,
                "flag_fin": 0,
                "flag_rst": 0,
                "flag_psh": 0,
                "flag_urg": 0,
                "flag_count": 1,
                "is_syn_only": 1,
                "is_encrypted_port": 0,
                "src_port": 41000,
                "src_port_category": "ephemeral",
                "dst_port_category": "well_known",
                "flow_duration_class": "short",
                "label_binary": int(label != 0),
                "label_multiclass": label,
                "date": pd.Timestamp("2026-07-01"),
                "src_ip": src_ip,
            })

        with tempfile.TemporaryDirectory() as temp_dir:
            parquet_path = Path(temp_dir) / "flows.parquet"
            pd.DataFrame(rows).to_parquet(parquet_path, index=False)
            query = _multiplicity_with_weight_query(
                str(parquet_path).replace("\\", "/"), "TRUE"
            )

            with duckdb.connect() as connection:
                result = connection.execute(query).df()

        minority = result[result["label_multiclass"] == 2]
        majority = result[result["label_multiclass"] == 0]
        self.assertEqual(len(minority), 2)
        self.assertEqual(minority["flow_weight"].tolist(), [1, 1])
        self.assertEqual(len(majority), 1)
        self.assertEqual(int(majority["flow_weight"].iloc[0]), 2)


if __name__ == "__main__":
    unittest.main()
