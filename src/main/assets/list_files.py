import os

def list_files(startpath, output_file):
    with open(output_file, 'w') as f:
        for root, dirs, files in os.walk(startpath):
            for filename in files:
                f.write('{}\n'.format(os.path.join(root, filename)))

list_files('.', 'config_files.txt')