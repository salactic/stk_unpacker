## Shiva3D Engine .STK File Unpacker
Stk_unpacker is a command line tool written in C++ for extracting resources from .stk archives, which are used in Shiva3D games.
## Usage of unpacker
1. Get your .stk file.
2. ```bash
   stk_unpacker.exe <input_stk_pak_file> <output_directory>
    ```
4. Extracted files will be in <output_directory>.
## Usage of packer
1. Get your files for .stk archive.
2. ```text
   stk_packer [options] <input_directory> <output_stk_file>
   
   Options:
      --no-cache          Disable reading/writing compressed file cache
      --cache-dir <dir>   Directory for cached compressed files (default: <output_stk_file>.cache)
   Example:
      stk_packer ./my_assets_dir package.stk
      stk_packer --no-cache ./my_assets_dir package.stk;
      ```
4. Generated .stk will be <output_stk_file>.
