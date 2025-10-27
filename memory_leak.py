import time

def memory_leak_simple():
    leaked_data = []
    
    try:
        while True:
            large_data = 'X' * 1000000  
            leaked_data.append(large_data)
            print(f"Использовано памяти: {len(leaked_data)} MB")
            time.sleep(0.1)
    except KeyboardInterrupt:
        print("Скрипт остановлен")

if __name__ == "__main__":
    memory_leak_simple()