import os
import pandas as pd

def inspect_data_folder(data_dir="data"):
    if not os.path.exists(data_dir):
        print(f"❌ Data directory '{data_dir}' not found. Please create it and extract your CSV there.")
        return

    csv_files = [f for f in os.listdir(data_dir) if f.endswith(".csv")]
    if not csv_files:
        print(f"❌ No CSV files found in '{data_dir}'. Please move your extracted CSV dataset here.")
        return

    print(f"🔍 Found {len(csv_files)} CSV file(s) in '{data_dir}':")
    for csv_file in csv_files:
        file_path = os.path.join(data_dir, csv_file)
        print(f"\n--- Inspecting {csv_file} ---")
        try:
            # Read first 5 rows to see headers
            df = pd.read_csv(file_path, nrows=5)
            print("Columns/Headers found:")
            print(list(df.columns))
            print("\nFirst 3 rows sample:")
            print(df.head(3))
            
            # Print total row count estimation (fast count)
            row_count = sum(1 for _ in open(file_path, "r", encoding="utf-8", errors="ignore")) - 1
            print(f"\nEstimated total rows: {row_count:,}")
        except Exception as e:
            print(f"❌ Error reading {csv_file}: {e}")

if __name__ == "__main__":
    inspect_data_folder()
