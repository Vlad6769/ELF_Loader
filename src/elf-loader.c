// SPDX-License-Identifier: BSD-3-Clause

#include <stdint.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/types.h>
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>

long round_addr(Elf64_Addr p_addr, long pagesize){
	int cnt = 0;
	while(p_addr >= pagesize){
		cnt++;
		p_addr = p_addr - pagesize;
	}
	return cnt * pagesize;
}

long size_calculator(Elf64_Addr p_addr, Elf64_Xword p_memsz, long pagesize){
	long rest = p_addr % pagesize;
	long total = rest + p_memsz;
	int cnt=0;
	while(total >= pagesize){
		cnt++;
		total = total - pagesize;
	}
	if(total) cnt++;
	return cnt * pagesize;
}

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);
	unsigned char *elf_contents_char = (unsigned char *) elf_contents;
	struct stat info;
	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */

	if ((elf_contents_char[0] != 0x7f) || (elf_contents_char[1] != 'E') || (elf_contents_char[2] != 'L') || (elf_contents_char[3] != 'F')) {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	} else {
		if ((elf_contents_char[4] != 2)) {
			fprintf(stderr, "Not a 64-bit ELF\n");
			exit(4);
		}
	}

	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */

	Elf64_Ehdr *ehdr = (Elf64_Ehdr *)elf_contents_char;
	Elf64_Phdr *phdr = (Elf64_Phdr *)(elf_contents_char + ehdr->e_phoff);

	long pagesize = sysconf(_SC_PAGESIZE);

	for (int i = 0; i < ehdr->e_phnum; i++) {
		if (phdr[i].p_type == PT_LOAD) {
			long addr = round_addr(phdr[i].p_vaddr, pagesize);
			long size = size_calculator(phdr[i].p_vaddr, phdr[i].p_memsz, pagesize);
			void *map = mmap((void *)addr, size, PROT_EXEC | PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_FIXED | MAP_PRIVATE, -1, 0);

			memcpy((void *)phdr[i].p_vaddr, elf_contents_char+phdr[i].p_offset, phdr[i].p_filesz);

			memset((void *)(phdr[i].p_vaddr + phdr[i].p_filesz), 0, phdr[i].p_memsz-phdr[i].p_filesz);
		}
	}

	//munmap(elf_contents, info.st_size);
	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */

	for (int i = 0; i < ehdr->e_phnum; i++) {
		if (phdr[i].p_type == PT_LOAD) {
			long addr = round_addr(phdr[i].p_vaddr, pagesize);
			long size = size_calculator(phdr[i].p_vaddr, phdr[i].p_memsz, pagesize);

			int protection = 0;
			if(phdr[i].p_flags & PF_R) protection += 1;
			if(phdr[i].p_flags & PF_W) protection += 2;
			if(phdr[i].p_flags & PF_X) protection += 4;
			mprotect((void *)addr, size, protection);
		}
	}

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */
	void *sp = NULL;
	unsigned char *cursor = (unsigned char *)sp;
	void *stiva = mmap(NULL, 100 * pagesize, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	
	cursor = (unsigned char *)stiva + 100 * pagesize;
	cursor = cursor - (uintptr_t)cursor % 16;

	cursor -= 8; *(uintptr_t *)cursor = 0;
	cursor -= 8; *(uintptr_t *)cursor = AT_NULL;
	
	cursor -= 8; *(uintptr_t *)cursor = ehdr->e_phoff;
	cursor -= 8; *(uintptr_t *)cursor = AT_PHDR;

	cursor -= 8; *(uintptr_t *)cursor = ehdr->e_phentsize;
	cursor -= 8; *(uintptr_t *)cursor = AT_PHENT;

	cursor -= 8; *(uintptr_t *)cursor = ehdr->e_phnum;
	cursor -= 8; *(uintptr_t *)cursor = AT_PHNUM;

	cursor -= 8; *(uintptr_t *)cursor = ehdr->e_entry;
	cursor -= 8; *(uintptr_t *)cursor = AT_ENTRY;
	
	cursor -= 8; *(uintptr_t *)cursor = pagesize;
	cursor -= 8; *(uintptr_t *)cursor = AT_PAGESZ;

	cursor -= 8; *(uintptr_t *)cursor = 0;
	cursor -= 8; *(uintptr_t *)cursor = AT_BASE;

	cursor -= 8; *(uintptr_t *)cursor = 0;
	cursor -= 8; *(uintptr_t *)cursor = AT_FLAGS;

	//unsigned char *provizoriu = (unsigned char *)cursor;
	cursor -= 16;

	unsigned char *val = cursor;
	for (int i=0; i < 16; i++) {
		val[i] = rand();
	}
	//cursor = (unsigned char *)provizoriu;

	cursor -= 8; *(uintptr_t *)cursor = (uintptr_t )val;
	cursor -= 8; *(uintptr_t *)cursor = AT_RANDOM;

	cursor -= 8; *(uintptr_t *)cursor = 0;

	char *envp_pointers [999];
	int envc = 0;
	
	while(envp[envc] != NULL){
		//unsigned char *temp = (unsigned char *)cursor;
		int n = strlen(envp[envc]) + 1;
		
		cursor -= n;
		memcpy(cursor, envp[envc], n);
		//cursor = (unsigned char *) temp;
		envp_pointers[envc] = (char *) cursor;
		envc++;
	}

	for (int i = envc-1; i >= 0; i--) {
		cursor -= 8; *(uintptr_t *)cursor = (uintptr_t)envp_pointers[i];
	}

	cursor -= 8; *(uintptr_t *)cursor = 0;

	char *argv_pointers [999];

	for (int i = 0; i < argc; i++) {
		//unsigned char *temp = (unsigned char *)cursor;
		int n = strlen(argv[i]) + 1;

		cursor -= n;
		memcpy(cursor, argv[i], n);
		//cursor = (unsigned char *) temp;
		argv_pointers[i] = (char *) cursor;
	}

	for (int i = argc-1; i >= 0; i--) {
		cursor -= 8; *(uintptr_t *)cursor = (uintptr_t)argv_pointers[i];
	}

	cursor -= 8; *(uintptr_t *)cursor = argc;

	sp = (void *)cursor;
	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void *) ehdr->e_entry;

	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
