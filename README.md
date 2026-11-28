# RedEye-Reverse-Engineering
Static analysis notes PE header inspection and defensive mitigation documentation for RedEye

# RedEye.exe Static Analysis

Catatan triage awal dan analisis statis berkas sampel biner RedEye.exe di lingkungan terisolasi pada Kali Linux.

## Identitas dan Ukuran Berkas

* Ukuran berkas: sekitar 11 MB (11099136 byte / 10.58 MiB)
* SHA-256: 9ac9f207060c28972ede6284137698ce0769e3695c7ad98ab320605d23362305
* Waktu kompilasi: Tue Jun 5 18:56:17 2018 (linker versi 11.0)
* Status tanda tangan digital: tidak ditandatangani (signed: false)

## Format dan Struktur Biner PE32

* Format dan arsitektur: PE32 executable (pei-i386, magic 010b) 32-bit untuk subsistem Windows GUI
* Runtime: .NET Common Language Runtime (CIL) dengan impor mscoree.dll (_CorExeMain)
* Tata letak memori: ImageBase di 00400000, AddressOfEntryPoint di 00a7ccae, BaseOfCode di 00002000, dan BaseOfData di 00a7e000
* Karakteristik: Characteristics 0x122 dan DllCharacteristics 0x00008560 (HIGH_ENTROPY_VA, ASLR, DEP/NX, NO_SEH, TERMINAL_SERVICE_AWARE)
* Direktori data: Import Directory, Resource Directory (.rsrc), Base Relocation Directory (.reloc), dan Import Address Table aktif, sedangkan Debug Directory dan Security Directory kosong

### Seksi PE32

| Seksi | Offset / Alamat | Ukuran | Izin | Catatan |
| --- | --- | --- | --- | --- |
| .text | vaddr 0x00402000 | 0xa7ae00 byte | -r-x | Ukuran kode besar untuk stub .NET, berindikasi memuat data atau payload terbungkus |
| .rsrc | vaddr 0x00e7e000 | 0x1aa00 byte | -r-- | Menyimpan resource gambar PNG, version info, dan manifes XML |
| .reloc | vaddr 0x00e9a000 | 0x200 byte | -r-- | Direktori relokasi dasar |

## Metadata Resource dan Masquerading

* Identitas penyamaran: Comments, CompanyName, FileDescription, LegalTrademarks, dan ProductName memakai label Windows Update
* Nama internal: InternalName dan OriginalFilename tercatat sebagai RedEye.exe
* Versi dan hak cipta: FileVersion, ProductVersion, dan Assembly Version tertulis 1.0.0.0 dengan hak cipta tahun 2018
* Manifest aplikasi: meminta requestedExecutionLevel level="highestAvailable" dengan uiAccess="false", mengaktifkan dpiAware, dan menyertakan komentar template berbahasa Jerman terkait deaktivasi virtualisasi berkas dan registri
* Resource grafis: ditemukan fragmen header PNG (PNG, IHDR, IDAT, IEND) di dalam seksi .rsrc

## Indikasi String dan Obfuscation

* Banyak karakter acak dan fragmen teks yang tidak beraturan pada keluaran awal menandakan kemungkinan packing, obfuscation, atau data terenkripsi/terkompresi
* Muncul potongan fragmen acak seperti DLL{k, dll{, eXeZ, dan "cMd di samping referensi runtime .NET seperti GetExecutingAssembly, _CorExeMain, dan mscoree.dll

## Perintah Pemeriksaan Lanjutan

* Informasi header dan metadata: rabin2 -I RedEye.exe dan objdump -p RedEye.exe

## Catatan Mitigasi dan Deteksi

* Pemantauan eksekusi .NET: awasi biner berbasis CIL / mscoree.dll yang berjalan dari direktori pengguna seperti Downloads, Temp, atau AppData.
* Inkonsistensi metadata dan nama berkas: perhatikan berkas dengan metadata menyerupai komponen sistem seperti Windows Update namun memiliki nama internal berbeda atau dijalankan di luar jalur sistem resmi.
* Permintaan hak akses: beri perhatian khusus pada aplikasi non-sistem yang meminta requestedExecutionLevel level="highestAvailable" tanpa tanda tangan penerbit tepercaya.
* Triage ukuran seksi: audit biner .NET dengan ukuran seksi .text yang jauh melebihi ukuran stub standar untuk mendeteksi payload atau resource tersembunyi.
* Daftar seksi dan entropi: rabin2 -S RedEye.exe, rabin2 -E RedEye.exe, dan objdump -h RedEye.exe
* Ekstraksi string ASCII dan UTF-16LE: rabin2 -z RedEye.exe, rabin2 -zz RedEye.exe, dan strings -el RedEye.exe
