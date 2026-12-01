/* SPDX-License-Identifier: GPL-2.0 */
/*
 * fs-verity: read-only file-based authenticity protection
 *
 * This header declares the interface between the fs/verity/ support layer and
 * filesystems that support fs-verity.
 *
 * Copyright 2019 Google LLC
 */

#ifndef _LINUX_FSVERITY_H
#define _LINUX_FSVERITY_H

#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <crypto/hash_info.h>
#include <crypto/sha2.h>
#include <uapi/linux/fsverity.h>

/*
 * Largest digest size among all hash algorithms supported by fs-verity.
 * Currently assumed to be <= size of fsverity_descriptor::root_hash.
 */
#define FS_VERITY_MAX_DIGEST_SIZE	SHA512_DIGEST_SIZE

/* Arbitrary limit to bound the kmalloc() size.  Can be changed. */
#define FS_VERITY_MAX_DESCRIPTOR_SIZE	16384

struct fsverity_info;

/* Verity operations for filesystems */
struct fsverity_operations {
	/**
	 * Begin enabling verity on the given file.
	 *
	 * @filp: a readonly file descriptor for the file
	 *
	 * The filesystem must do any needed filesystem-specific preparations
	 * for enabling verity, e.g. evicting inline data.  It also must return
	 * -EBUSY if verity is already being enabled on the given file.
	 *
	 * i_rwsem is held for write.
	 *
	 * Return: 0 on success, -errno on failure
	 */
	int (*begin_enable_verity)(struct file *filp);

	/**
	 * End enabling verity on the given file.
	 *
	 * @filp: a readonly file descriptor for the file
	 * @desc: the verity descriptor to write, or NULL on failure
	 * @desc_size: size of verity descriptor, or 0 on failure
	 * @merkle_tree_size: total bytes the Merkle tree took up
	 *
	 * If desc == NULL, then enabling verity failed and the filesystem only
	 * must do any necessary cleanups.
	 *
	 * Else, the filesystem must store the given verity descriptor to a
	 * fs-specific location associated with the inode and do any fs-specific
	 * actions needed to mark the inode as a verity inode, e.g. set a bit in
	 * the on-disk inode.  Finally, on success (only when rollback is no
	 * longer possible!) it must set S_VERITY in the VFS inode.
	 *
	 * i_rwsem is held for write, but it may have been dropped between
	 * ->begin_enable_verity() and ->end_enable_verity().
	 *
	 * Return: 0 on success, -errno on failure
	 */
	int (*end_enable_verity)(struct file *filp, const void *desc,
				 size_t desc_size, u64 merkle_tree_size);

	/**
	 * Get the verity descriptor of the given inode.
	 *
	 * @inode: an inode with the S_VERITY flag set
	 * @buf: buffer in which to place the verity descriptor
	 * @bufsize: size of @buf, or 0 to retrieve the size only
	 *
	 * If bufsize == 0, then the size of the verity descriptor is returned.
	 * Otherwise the verity descriptor is written to 'buf' and its actual
	 * size is returned; -ERANGE is returned if it's too large.  This may be
	 * called by multiple processes concurrently on the same inode.
	 *
	 * Return: the size on success, -errno on failure
	 */
	int (*get_verity_descriptor)(struct inode *inode, void *buf,
				     size_t bufsize);

	/**
	 * Read a Merkle tree page of the given inode.
	 *
	 * @inode: the inode
	 * @index: 0-based index of the page within the Merkle tree
	 * @nowait: if true, do not sleep or perform I/O; return ERR_PTR(-EAGAIN)
	 *	    if the page is not already cached and uptodate
	 *
	 * This can be called at any time on an open verity file.  It may be
	 * called by multiple processes concurrently, even with the same page.
	 *
	 * Note that this must retrieve a *page*, not necessarily a *block*.
	 *
	 * Return: the page on success, ERR_PTR() on failure
	 */
	struct page *(*read_merkle_tree_page)(struct inode *inode,
					      pgoff_t index, bool nowait);

	/**
	 * Perform readahead of a Merkle tree for the given inode.
	 *
	 * @inode: the inode
	 * @index: 0-based index of the first page within the Merkle tree
	 * @nr_pages: number of pages to be read ahead.
	 *
	 * This can be called at any time on an open verity file.  It may be
	 * called by multiple processes concurrently, even with the same range.
	 *
	 * Optional method so that ->read_merkle_tree_page preferably finds
	 * cached data instead of issuing dependent I/O.
	 */
	void (*readahead_merkle_tree)(struct inode *inode, pgoff_t index,
				      unsigned long nr_pages);

	/**
	 * Write a Merkle tree block to the given file.
	 *
	 * @file: the file for which the Merkle tree is being built
	 * @buf: the Merkle tree block to write
	 * @pos: the position of the block in the Merkle tree (in bytes)
	 * @size: the Merkle tree block size (in bytes)
	 * @zero_digest: the hash of the all-zeroes block
	 * @digest_size: size of zero_digest, in bytes
	 *
	 * This is only called between ->begin_enable_verity() and
	 * ->end_enable_verity().
	 *
	 * Return: 0 on success, -errno on failure
	 */
	int (*write_merkle_tree_block)(struct file *file, const void *buf,
				       u64 pos, unsigned int size,
				       const u8 *zero_digest,
				       unsigned int digest_size);
};

#ifdef CONFIG_FS_VERITY
/**
 * fsverity_active() - do reads from the inode need to go through fs-verity?
 * @inode: inode to check
 *
 * This checks whether the inode's verity info has been set, and reads need
 * to verify the file data.
 *
 * Return: true if reads need to go through fs-verity, otherwise false
 */
static inline bool fsverity_active(const struct inode *inode)
{
	if (IS_VERITY(inode)) {
		/*
		 * This pairs with the try_cmpxchg in set_mask_bits()
		 * used to set the S_VERITY bit in i_flags.
		 */
		smp_mb();
		return true;
	}

	return false;
}

struct fsverity_info *__fsverity_get_info(const struct inode *inode);
/**
 * fsverity_get_info - get fsverity information for an inode
 * @inode: inode to operate on.
 *
 * This gets the fsverity_info for @inode if it exists.  Safe to call without
 * knowin that a fsverity_info exist for @inode, including on file systems that
 * do not support fsverity.
 */
static inline struct fsverity_info *fsverity_get_info(const struct inode *inode)
{
	if (!fsverity_active(inode))
		return NULL;
	return __fsverity_get_info(inode);
}

/* enable.c */

int fsverity_ioctl_enable(struct file *filp, const void __user *arg);

/* measure.c */

int fsverity_ioctl_measure(struct file *filp, void __user *arg);
int fsverity_get_digest(struct inode *inode,
			u8 raw_digest[FS_VERITY_MAX_DIGEST_SIZE],
			u8 *alg, enum hash_algo *halg);

/* open.c */

int __fsverity_file_open(struct inode *inode, struct file *filp);

/* read_metadata.c */

int fsverity_ioctl_read_metadata(struct file *filp, const void __user *uarg);

/* verify.c */

void fsverity_readahead(struct fsverity_info *vi, pgoff_t index,
			unsigned long nr_pages);
bool fsverity_verify_blocks(struct fsverity_info *vi, struct folio *folio,
			    size_t len, size_t offset);
void fsverity_verify_bio(struct fsverity_info *vi, struct bio *bio);
void fsverity_enqueue_verify_work(struct work_struct *work);
void fsverity_end_read_unverified(struct folio *folio);
int fsverity_verify_pending_folio(struct folio *folio, bool nowait);
unsigned int fsverity_verify_pending_folios(struct address_space *mapping,
					    struct folio **folios,
					    unsigned int nr_folios, bool nowait);
int fsverity_verify_read_folio(struct folio *folio);
void fsverity_verify_pending_range(struct address_space *mapping,
				   pgoff_t start, pgoff_t end, bool nowait);
void fsverity_fill_zerohash(struct folio *folio, size_t offset, size_t len,
			    struct fsverity_info *vi);

#else /* !CONFIG_FS_VERITY */

static inline bool fsverity_active(const struct inode *inode)
{
	return false;
}

static inline struct fsverity_info *fsverity_get_info(const struct inode *inode)
{
	return NULL;
}

/* enable.c */

static inline int fsverity_ioctl_enable(struct file *filp,
					const void __user *arg)
{
	return -EOPNOTSUPP;
}

/* measure.c */

static inline int fsverity_ioctl_measure(struct file *filp, void __user *arg)
{
	return -EOPNOTSUPP;
}

static inline int fsverity_get_digest(struct inode *inode,
				      u8 raw_digest[FS_VERITY_MAX_DIGEST_SIZE],
				      u8 *alg, enum hash_algo *halg)
{
	/*
	 * fsverity is not enabled in the kernel configuration, so always report
	 * that the file doesn't have fsverity enabled (digest size 0).
	 */
	return 0;
}

/* open.c */

static inline int __fsverity_file_open(struct inode *inode, struct file *filp)
{
	return -EOPNOTSUPP;
}

/* read_metadata.c */

static inline int fsverity_ioctl_read_metadata(struct file *filp,
					       const void __user *uarg)
{
	return -EOPNOTSUPP;
}

/* verify.c */

static inline void fsverity_readahead(struct fsverity_info *vi, pgoff_t index,
				      unsigned long nr_pages)
{
}

static inline bool fsverity_verify_blocks(struct fsverity_info *vi,
					  struct folio *folio, size_t len,
					  size_t offset)
{
	WARN_ON_ONCE(1);
	return false;
}

static inline void fsverity_verify_bio(struct fsverity_info *vi,
				       struct bio *bio)
{
	WARN_ON_ONCE(1);
}

static inline void fsverity_enqueue_verify_work(struct work_struct *work)
{
	WARN_ON_ONCE(1);
}

static inline void fsverity_end_read_unverified(struct folio *folio)
{
	WARN_ON_ONCE(1);
	folio_end_read(folio, false);
}

static inline int fsverity_verify_pending_folio(struct folio *folio,
						bool nowait)
{
	return folio_test_uptodate(folio) ? 0 : -EIO;
}

static inline unsigned int
fsverity_verify_pending_folios(struct address_space *mapping,
			       struct folio **folios, unsigned int nr_folios,
			       bool nowait)
{
	return 0;
}

static inline int fsverity_verify_read_folio(struct folio *folio)
{
	return -EIO;
}

static inline void fsverity_verify_pending_range(struct address_space *mapping,
						 pgoff_t start, pgoff_t end,
						 bool nowait)
{
}

static inline void fsverity_fill_zerohash(struct folio *folio, size_t offset,
		size_t len, struct fsverity_info *vi)
{
	WARN_ON_ONCE(1);
}

#endif	/* !CONFIG_FS_VERITY */

/**
 * fsverity_folio_needs_verify() - does a just-read folio need verification?
 * @folio: a locked pagecache folio whose read has just completed successfully
 *
 * Return: true if @folio is a data folio of a file on which fs-verity is active
 */
static inline bool fsverity_folio_needs_verify(const struct folio *folio)
{
	const struct inode *inode = folio->mapping->host;

	return fsverity_active(inode) && folio_pos(folio) < i_size_read(inode);
}

/**
 * fsverity_folio_end_read() - end read on a pagecache folio
 * @folio: the locked, non-uptodate pagecache folio
 * @success: true if the folio's data was read successfully
 *
 * Filesystems that read data directly into the pagecache can call this instead
 * of folio_end_read() from their read completion, in any context.  It's
 * equivalent to folio_end_read(), except that if @success is true and @folio
 * is a data folio of a verity file, the folio is left pending verification
 * (see fsverity_end_read_unverified()) rather than being marked uptodate.
 * When CONFIG_FS_VERITY=n, this is simply folio_end_read().
 *
 * Context: Any context except NMI.
 */
static inline void fsverity_folio_end_read(struct folio *folio, bool success)
{
	if (success && fsverity_folio_needs_verify(folio))
		fsverity_end_read_unverified(folio);
	else
		folio_end_read(folio, success);
}

/**
 * fsverity_folio_pending() - is a folio pending fs-verity verification?
 * @inode: the inode that owns @folio
 * @folio: the pagecache folio
 *
 * Return: true if @folio is a data folio of a verity file whose read completed
 *	   via fsverity_end_read_unverified() and which hasn't been verified yet
 */
static inline bool fsverity_folio_pending(const struct inode *inode,
					  const struct folio *folio)
{
	return unlikely(folio_test_need_verify(folio)) &&
	       fsverity_active(inode) &&
	       folio_pos(folio) < i_size_read(inode);
}

static inline bool fsverity_verify_folio(struct fsverity_info *vi,
					 struct folio *folio)
{
	return fsverity_verify_blocks(vi, folio, folio_size(folio), 0);
}

/**
 * fsverity_file_open() - prepare to open a verity file
 * @inode: the inode being opened
 * @filp: the struct file being set up
 *
 * When opening a verity file, deny the open if it is for writing.  Otherwise,
 * set up the inode's verity info if not already done.
 *
 * When combined with fscrypt, this must be called after fscrypt_file_open().
 * Otherwise, we won't have the key set up to decrypt the verity metadata.
 *
 * Return: 0 on success, -errno on failure
 */
static inline int fsverity_file_open(struct inode *inode, struct file *filp)
{
	if (IS_VERITY(inode))
		return __fsverity_file_open(inode, filp);
	return 0;
}

int fsverity_ensure_verity_info(struct inode *inode);

void fsverity_cleanup_inode(struct inode *inode);

struct page *generic_read_merkle_tree_page(struct inode *inode, pgoff_t index,
					   bool nowait);
void generic_readahead_merkle_tree(struct inode *inode, pgoff_t index,
				   unsigned long nr_pages);
int fsverity_pagecache_read(struct inode *inode, void *buf, size_t count,
			    loff_t pos);

#endif	/* _LINUX_FSVERITY_H */
