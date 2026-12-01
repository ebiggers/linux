// SPDX-License-Identifier: GPL-2.0
/*
 * Data verification functions, i.e. hooks for ->readahead()
 *
 * Copyright 2019 Google LLC
 */

#include "fsverity_private.h"

#include <linux/bio.h>
#include <linux/export.h>
#include <linux/folio_batch.h>
#include <linux/fserror.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>

#define FS_VERITY_MAX_PENDING_BLOCKS 2

struct fsverity_pending_block {
	const void *data;
	u64 pos;
	unsigned int folio_idx;
	u8 real_hash[FS_VERITY_MAX_DIGEST_SIZE];
};

struct fsverity_verification_context {
	struct fsverity_info *vi;

	/*
	 * This is the queue of data blocks that are pending verification.  When
	 * the crypto layer supports interleaved hashing, we allow multiple
	 * blocks to be queued up in order to utilize it.  This can improve
	 * performance significantly vs. sequential hashing of each block.
	 */
	int num_pending;
	int max_pending;
	struct fsverity_pending_block
		pending_blocks[FS_VERITY_MAX_PENDING_BLOCKS];
};

static struct workqueue_struct *fsverity_read_workqueue;

/**
 * fsverity_readahead() - kick off readahead on fsverity hashes
 * @vi:			fsverity_info for the inode to be read
 * @index:		first file data page index that is being read
 * @nr_pages:		number of file data pages to be read
 *
 * Start readahead on the fsverity hashes that are needed to verify the file
 * data in the range from @index to @index + @nr_pages (exclusive upper bound).
 *
 * To be called from the file systems' ->read_folio and ->readahead methods to
 * ensure that the hashes are already cached on completion of the file data
 * read if possible.
 */
void fsverity_readahead(struct fsverity_info *vi, pgoff_t index,
			unsigned long nr_pages)
{
	struct inode *inode = vi->inode;
	const struct merkle_tree_params *params = &vi->tree_params;
	u64 start_hidx = (u64)index << params->log_blocks_per_page;
	u64 end_hidx =
		(((u64)index + nr_pages) << params->log_blocks_per_page) - 1;
	int level;

	if (!inode->i_sb->s_vop->readahead_merkle_tree)
		return;

	for (level = 0; level < params->num_levels; level++) {
		unsigned long level_start = params->level_start[level];
		unsigned long next_start_hidx = start_hidx >> params->log_arity;
		unsigned long next_end_hidx = end_hidx >> params->log_arity;
		pgoff_t start_idx = (level_start + next_start_hidx) >>
				    params->log_blocks_per_page;
		pgoff_t end_idx = (level_start + next_end_hidx) >>
				  params->log_blocks_per_page;

		inode->i_sb->s_vop->readahead_merkle_tree(
			inode, start_idx, end_idx - start_idx + 1);

		start_hidx = next_start_hidx;
		end_hidx = next_end_hidx;
	}
}
EXPORT_SYMBOL_GPL(fsverity_readahead);

/*
 * Returns true if the hash block with index @hblock_idx in the tree, located in
 * @hpage, has already been verified.
 */
static bool is_hash_block_verified(struct fsverity_info *vi, struct page *hpage,
				   unsigned long hblock_idx)
{
	unsigned int blocks_per_page;
	unsigned int i;

	/*
	 * When the Merkle tree block size and page size are the same, then the
	 * ->hash_block_verified bitmap isn't allocated, and we use PG_checked
	 * to directly indicate whether the page's block has been verified.
	 *
	 * Using PG_checked also guarantees that we re-verify hash pages that
	 * get evicted and re-instantiated from the backing storage, as new
	 * pages always start out with PG_checked cleared.
	 */
	if (!vi->hash_block_verified)
		return PageChecked(hpage);

	/*
	 * When the Merkle tree block size and page size differ, we use a bitmap
	 * to indicate whether each hash block has been verified.
	 *
	 * However, we still need to ensure that hash pages that get evicted and
	 * re-instantiated from the backing storage are re-verified.  To do
	 * this, we use PG_checked again, but now it doesn't really mean
	 * "checked".  Instead, now it just serves as an indicator for whether
	 * the hash page is newly instantiated or not.  If the page is new, as
	 * indicated by PG_checked=0, we clear the bitmap bits for the page's
	 * blocks since they are untrustworthy, then set PG_checked=1.
	 * Otherwise we return the bitmap bit for the requested block.
	 *
	 * Multiple threads may execute this code concurrently on the same page.
	 * This is safe because we use memory barriers to ensure that if a
	 * thread sees PG_checked=1, then it also sees the associated bitmap
	 * clearing to have occurred.  Also, all writes and their corresponding
	 * reads are atomic, and all writes are safe to repeat in the event that
	 * multiple threads get into the PG_checked=0 section.  (Clearing a
	 * bitmap bit again at worst causes a hash block to be verified
	 * redundantly.  That event should be very rare, so it's not worth using
	 * a lock to avoid.  Setting PG_checked again has no effect.)
	 */
	if (PageChecked(hpage)) {
		/*
		 * A read memory barrier is needed here to give ACQUIRE
		 * semantics to the above PageChecked() test.
		 */
		smp_rmb();
		return test_bit(hblock_idx, vi->hash_block_verified);
	}
	blocks_per_page = vi->tree_params.blocks_per_page;
	hblock_idx = round_down(hblock_idx, blocks_per_page);
	for (i = 0; i < blocks_per_page; i++)
		clear_bit(hblock_idx + i, vi->hash_block_verified);
	/*
	 * A write memory barrier is needed here to give RELEASE semantics to
	 * the below SetPageChecked() operation.
	 */
	smp_wmb();
	SetPageChecked(hpage);
	return false;
}

/*
 * Verify the hash of a single data block against the file's Merkle tree.
 *
 * In principle, we need to verify the entire path to the root node.  However,
 * for efficiency the filesystem may cache the hash blocks.  Therefore we need
 * only ascend the tree until an already-verified hash block is seen, and then
 * verify the path to that block.
 *
 * Return: 0 if the data block is valid, -EAGAIN if @nowait is true and a needed
 * Merkle tree page is not already cached and uptodate, or -EIO on verification
 * or I/O error.
 */
static int verify_data_block(struct fsverity_info *vi,
			     const struct fsverity_pending_block *dblock,
			     bool nowait)
{
	struct inode *inode = vi->inode;
	const u64 data_pos = dblock->pos;
	const struct merkle_tree_params *params = &vi->tree_params;
	const unsigned int hsize = params->digest_size;
	int level;
	int err;
	u8 _want_hash[FS_VERITY_MAX_DIGEST_SIZE];
	const u8 *want_hash;
	u8 real_hash[FS_VERITY_MAX_DIGEST_SIZE];
	/* The hash blocks that are traversed, indexed by level */
	struct {
		/* Page containing the hash block */
		struct page *page;
		/* Mapped address of the hash block (will be within @page) */
		const void *addr;
		/* Index of the hash block in the tree overall */
		unsigned long index;
		/* Byte offset of the wanted hash relative to @addr */
		unsigned int hoffset;
	} hblocks[FS_VERITY_MAX_LEVELS];

	trace_fsverity_verify_data_block(inode, params, data_pos);

	/*
	 * The index of the previous level's block within that level; also the
	 * index of that block's hash within the current level.
	 */
	u64 hidx = data_pos >> params->log_blocksize;

	/*
	 * Up to FS_VERITY_MAX_PENDING_BLOCKS + FS_VERITY_MAX_LEVELS pages may
	 * be mapped at once.
	 */
	static_assert(FS_VERITY_MAX_PENDING_BLOCKS + FS_VERITY_MAX_LEVELS <=
		      KM_MAX_IDX);

	if (unlikely(data_pos >= inode->i_size)) {
		/*
		 * This can happen in the data page spanning EOF when the Merkle
		 * tree block size is less than the page size.  The Merkle tree
		 * doesn't cover data blocks fully past EOF.  But the entire
		 * page spanning EOF can be visible to userspace via a mmap, and
		 * any part past EOF should be all zeroes.  Therefore, we need
		 * to verify that any data blocks fully past EOF are all zeroes.
		 */
		if (memchr_inv(dblock->data, 0, params->block_size)) {
			fsverity_err(inode,
				     "FILE CORRUPTED!  Data past EOF is not zeroed");
			fserror_report_data_lost(inode, data_pos,
						 params->block_size,
						 nowait ? GFP_NOWAIT : GFP_NOFS);
			return -EIO;
		}
		return 0;
	}

	/*
	 * Starting at the leaf level, ascend the tree saving hash blocks along
	 * the way until we find a hash block that has already been verified, or
	 * until we reach the root.
	 */
	for (level = 0; level < params->num_levels; level++) {
		unsigned long next_hidx;
		unsigned long hblock_idx;
		pgoff_t hpage_idx;
		unsigned int hblock_offset_in_page;
		unsigned int hoffset;
		struct page *hpage;
		const void *haddr;

		/*
		 * The index of the block in the current level; also the index
		 * of that block's hash within the next level.
		 */
		next_hidx = hidx >> params->log_arity;

		/* Index of the hash block in the tree overall */
		hblock_idx = params->level_start[level] + next_hidx;

		/* Index of the hash page in the tree overall */
		hpage_idx = hblock_idx >> params->log_blocks_per_page;

		/* Byte offset of the hash block within the page */
		hblock_offset_in_page =
			(hblock_idx << params->log_blocksize) & ~PAGE_MASK;

		/* Byte offset of the hash within the block */
		hoffset = (hidx << params->log_digestsize) &
			  (params->block_size - 1);

		hpage = inode->i_sb->s_vop->read_merkle_tree_page(inode,
								  hpage_idx,
								  nowait);
		if (IS_ERR(hpage)) {
			err = PTR_ERR(hpage);
			if (!nowait || err != -EAGAIN) {
				fsverity_err(inode,
					     "Error %d reading Merkle tree page %lu",
					     err, hpage_idx);
				err = -EIO;
			}
			goto error;
		}
		haddr = kmap_local_page(hpage) + hblock_offset_in_page;
		if (is_hash_block_verified(vi, hpage, hblock_idx)) {
			memcpy(_want_hash, haddr + hoffset, hsize);
			want_hash = _want_hash;
			kunmap_local(haddr);
			put_page(hpage);
			trace_fsverity_merkle_hit(inode, data_pos, hblock_idx,
					level,
					hoffset >> params->log_digestsize);
			goto descend;
		}
		hblocks[level].page = hpage;
		hblocks[level].addr = haddr;
		hblocks[level].index = hblock_idx;
		hblocks[level].hoffset = hoffset;
		hidx = next_hidx;
	}

	want_hash = vi->root_hash;
descend:
	/* Descend the tree verifying hash blocks. */
	for (; level > 0; level--) {
		struct page *hpage = hblocks[level - 1].page;
		const void *haddr = hblocks[level - 1].addr;
		unsigned long hblock_idx = hblocks[level - 1].index;
		unsigned int hoffset = hblocks[level - 1].hoffset;

		trace_fsverity_verify_merkle_block(inode, hblock_idx,
				level, hoffset >> params->log_digestsize);

		fsverity_hash_block(params, haddr, real_hash);
		if (memcmp(want_hash, real_hash, hsize) != 0)
			goto corrupted;
		/*
		 * Mark the hash block as verified.  This must be atomic and
		 * idempotent, as the same hash block might be verified by
		 * multiple threads concurrently.
		 */
		if (vi->hash_block_verified)
			set_bit(hblock_idx, vi->hash_block_verified);
		else
			SetPageChecked(hpage);
		memcpy(_want_hash, haddr + hoffset, hsize);
		want_hash = _want_hash;
		kunmap_local(haddr);
		put_page(hpage);
	}

	/* Finally, verify the hash of the data block. */
	if (memcmp(want_hash, dblock->real_hash, hsize) != 0)
		goto corrupted;
	return 0;

corrupted:
	fsverity_err(
		inode,
		"FILE CORRUPTED! pos=%llu, level=%d, want_hash=%s:%*phN, real_hash=%s:%*phN",
		data_pos, level - 1, params->hash_alg->name, hsize, want_hash,
		params->hash_alg->name, hsize,
		level == 0 ? dblock->real_hash : real_hash);
	fserror_report_data_lost(inode, data_pos, params->block_size,
				 nowait ? GFP_NOWAIT : GFP_NOFS);
	err = -EIO;
error:
	for (; level > 0; level--) {
		kunmap_local(hblocks[level - 1].addr);
		put_page(hblocks[level - 1].page);
	}
	return err;
}

static void
fsverity_init_verification_context(struct fsverity_verification_context *ctx,
				   struct fsverity_info *vi)
{
	ctx->vi = vi;
	ctx->num_pending = 0;
	if (vi->tree_params.hash_alg->algo_id == HASH_ALGO_SHA256 &&
	    sha256_finup_2x_is_optimized())
		ctx->max_pending = 2;
	else
		ctx->max_pending = 1;
}

static void
fsverity_clear_pending_blocks(struct fsverity_verification_context *ctx)
{
	int i;

	for (i = ctx->num_pending - 1; i >= 0; i--) {
		kunmap_local(ctx->pending_blocks[i].data);
		ctx->pending_blocks[i].data = NULL;
	}
	ctx->num_pending = 0;
}

static void
fsverity_verify_pending_blocks(struct fsverity_verification_context *ctx,
			       int *results, bool nowait)
{
	struct fsverity_info *vi = ctx->vi;
	const struct merkle_tree_params *params = &vi->tree_params;
	int i;

	if (ctx->num_pending == 0)
		return;

	if (ctx->num_pending == 2) {
		/* num_pending == 2 implies that the algorithm is SHA-256 */
		sha256_finup_2x(params->hashstate ? &params->hashstate->sha256 :
						    NULL,
				ctx->pending_blocks[0].data,
				ctx->pending_blocks[1].data, params->block_size,
				ctx->pending_blocks[0].real_hash,
				ctx->pending_blocks[1].real_hash);
	} else {
		for (i = 0; i < ctx->num_pending; i++)
			fsverity_hash_block(params, ctx->pending_blocks[i].data,
					    ctx->pending_blocks[i].real_hash);
	}

	for (i = 0; i < ctx->num_pending; i++) {
		unsigned int fidx = ctx->pending_blocks[i].folio_idx;

		if (results[fidx])
			continue;
		results[fidx] = verify_data_block(vi, &ctx->pending_blocks[i],
						  nowait);
	}
	fsverity_clear_pending_blocks(ctx);
}

static void fsverity_add_data_blocks(struct fsverity_verification_context *ctx,
				     struct folio *data_folio, size_t len,
				     size_t offset, unsigned int folio_idx,
				     int *results, bool nowait)
{
	struct fsverity_info *vi = ctx->vi;
	const struct merkle_tree_params *params = &vi->tree_params;
	const unsigned int block_size = params->block_size;
	u64 pos = (u64)data_folio->index << PAGE_SHIFT;

	if (WARN_ON_ONCE(len <= 0 || !IS_ALIGNED(len | offset, block_size))) {
		results[folio_idx] = -EIO;
		return;
	}
	if (WARN_ON_ONCE(!folio_test_locked(data_folio) ||
			 folio_test_uptodate(data_folio))) {
		results[folio_idx] = -EIO;
		return;
	}
	do {
		ctx->pending_blocks[ctx->num_pending].data =
			kmap_local_folio(data_folio, offset);
		ctx->pending_blocks[ctx->num_pending].pos = pos + offset;
		ctx->pending_blocks[ctx->num_pending].folio_idx = folio_idx;
		if (++ctx->num_pending == ctx->max_pending) {
			fsverity_verify_pending_blocks(ctx, results, nowait);
			if (results[folio_idx])
				return;
		}
		offset += block_size;
		len -= block_size;
	} while (len);
}

/**
 * fsverity_verify_blocks() - verify data in a folio
 * @vi: fsverity_info for the inode to be read
 * @folio: the folio containing the data to verify
 * @len: the length of the data to verify in the folio
 * @offset: the offset of the data to verify in the folio
 *
 * Verify data that has just been read from a verity file.  The data must be
 * located in a pagecache folio that is still locked and not yet uptodate.  The
 * length and offset of the data must be Merkle tree block size aligned.
 *
 * Return: %true if the data is valid, else %false.
 */
bool fsverity_verify_blocks(struct fsverity_info *vi, struct folio *folio,
			    size_t len, size_t offset)
{
	struct fsverity_verification_context ctx;
	int result = 0;

	fsverity_init_verification_context(&ctx, vi);
	fsverity_add_data_blocks(&ctx, folio, len, offset, 0, &result, false);
	fsverity_verify_pending_blocks(&ctx, &result, false);
	return result == 0;
}
EXPORT_SYMBOL_GPL(fsverity_verify_blocks);

#ifdef CONFIG_BLOCK
/**
 * fsverity_verify_bio() - verify a 'read' bio that has just completed
 * @vi: fsverity_info for the inode to be read
 * @bio: the bio to verify
 *
 * Verify the bio's data against the file's Merkle tree.  All bio data segments
 * must be aligned to the file's Merkle tree block size.  If any data fails
 * verification, then bio->bi_status is set to an error status.
 *
 * This is a helper function for use by the ->readahead() method of filesystems
 * that issue bios to read data directly into the page cache.  Filesystems that
 * populate the page cache without issuing bios (e.g. non block-based
 * filesystems) must instead call fsverity_verify_blocks() directly.  All
 * filesystems must also call fsverity_verify_blocks() on holes.
 */
void fsverity_verify_bio(struct fsverity_info *vi, struct bio *bio)
{
	struct fsverity_verification_context ctx;
	struct folio_iter fi;
	int result = 0;

	fsverity_init_verification_context(&ctx, vi);

	bio_for_each_folio_all(fi, bio) {
		fsverity_add_data_blocks(&ctx, fi.folio, fi.length, fi.offset,
					 0, &result, false);
		if (result)
			break;
	}
	fsverity_verify_pending_blocks(&ctx, &result, false);
	if (result)
		bio->bi_status = BLK_STS_IOERR;
}
EXPORT_SYMBOL_GPL(fsverity_verify_bio);
#endif /* CONFIG_BLOCK */

/**
 * fsverity_enqueue_verify_work() - enqueue work on the fs-verity workqueue
 * @work: the work to enqueue
 *
 * Enqueue verification work for asynchronous processing.
 */
void fsverity_enqueue_verify_work(struct work_struct *work)
{
	queue_work(fsverity_read_workqueue, work);
}
EXPORT_SYMBOL_GPL(fsverity_enqueue_verify_work);

void __init fsverity_init_workqueue(void)
{
	/*
	 * Use a high-priority workqueue to prioritize verification work, which
	 * blocks reads from completing, over regular application tasks.
	 *
	 * For performance reasons, don't use an unbound workqueue.  Using an
	 * unbound workqueue for crypto operations causes excessive scheduler
	 * latency on ARM64.
	 */
	fsverity_read_workqueue = alloc_workqueue("fsverity_read_queue",
						  WQ_HIGHPRI | WQ_PERCPU,
						  num_online_cpus());
	if (!fsverity_read_workqueue)
		panic("failed to allocate fsverity_read_queue");
}

/*
 * Verify data in a batch of locked, non-uptodate folios.  Each entry of
 * @results is set to 0 if the corresponding folio is valid, -EAGAIN if @nowait
 * is true and a needed Merkle tree page isn't cached, or -EIO on error.
 * Passing multiple folios allows interleaved hashing to be used across folios
 * even when each folio contains only a single Merkle tree block.
 */
static void fsverity_verify_folios(struct fsverity_info *vi,
				   struct folio **folios,
				   unsigned int nr_folios, int *results,
				   bool nowait)
{
	struct fsverity_verification_context ctx;
	unsigned int i;

	fsverity_init_verification_context(&ctx, vi);
	for (i = 0; i < nr_folios; i++)
		results[i] = 0;

	for (i = 0; i < nr_folios; i++)
		fsverity_add_data_blocks(&ctx, folios[i], folio_size(folios[i]),
					 0, i, results, nowait);
	fsverity_verify_pending_blocks(&ctx, results, nowait);
}

/**
 * fsverity_end_read_unverified() - end read on a folio pending verification
 * @folio: the locked, non-uptodate pagecache folio
 *
 * When all reads against a verity file's data folio have completed
 * successfully, filesystems can call this instead of folio_end_read() to defer
 * verification to the task that accesses the folio.  This sets PG_need_verify
 * (leaving PG_uptodate clear) and unlocks the folio.  The folio will be
 * verified and marked uptodate when it is accessed.  Most filesystems should
 * use fsverity_folio_end_read() instead of calling this directly.
 *
 * The folio's data must be final (e.g. already decrypted and decompressed), and
 * the folio must start before EOF of an inode on which fs-verity is active.
 * Otherwise the folio would never be verified and become uptodate.
 *
 * Context: Any context except NMI.
 */
void fsverity_end_read_unverified(struct folio *folio)
{
	VM_WARN_ON_ONCE_FOLIO(!folio_test_locked(folio), folio);
	VM_WARN_ON_ONCE_FOLIO(folio_test_uptodate(folio), folio);
	VM_WARN_ON_ONCE_FOLIO(!fsverity_folio_needs_verify(folio), folio);

	folio_set_need_verify(folio);
	folio_unlock(folio);
}
EXPORT_SYMBOL_GPL(fsverity_end_read_unverified);

static void fsverity_finish_pending_folio(struct folio *folio, bool valid)
{
	if (likely(valid)) {
		folio_mark_uptodate(folio);
		/*
		 * Order setting PG_uptodate before clearing PG_need_verify, so
		 * that lockless readers that see !PG_uptodate && !PG_need_verify
		 * can't miss a concurrent verification succeeding.  Pairs with
		 * smp_rmb() in fsverity_verify_read_folio().
		 */
		smp_wmb();
		folio_clear_need_verify(folio);
	} else {
		folio_clear_need_verify(folio);
		/*
		 * Release any filesystem private data (e.g. uptodate
		 * buffer_heads) so that a retry re-reads the data from disk.
		 */
		filemap_release_folio(folio, 0);
	}
}

/**
 * fsverity_verify_pending_folio() - verify a folio pending verification
 * @folio: the locked pagecache folio, with a valid ->mapping
 * @nowait: if true, don't sleep or do I/O to read Merkle tree pages
 *
 * If @folio is pending verification (see fsverity_folio_pending()), verify it
 * and mark it uptodate if valid.
 *
 * Context: Process context.  May sleep unless @nowait is true.
 * Return: 0 if the folio is now uptodate, -EAGAIN if @nowait is true and a
 *	   needed Merkle tree page isn't cached, or -EIO otherwise.
 */
int fsverity_verify_pending_folio(struct folio *folio, bool nowait)
{
	struct inode *inode = folio->mapping->host;
	struct fsverity_info *vi;
	int result;

	if (folio_test_uptodate(folio))
		return 0;
	if (!fsverity_folio_pending(inode, folio))
		return -EIO;
	/*
	 * Some filesystems set S_VERITY when loading the inode, while the
	 * fsverity_info is loaded only when the file is opened.  So in
	 * principle, data could be read through a path that doesn't open the
	 * file and be left pending verification with no fsverity_info yet.
	 * Such data can't be verified, so just fail.  The folio stays pending,
	 * so it can still be verified once the file has been opened.
	 */
	vi = fsverity_get_info(inode);
	if (unlikely(!vi))
		return -EIO;
	fsverity_verify_folios(vi, &folio, 1, &result, nowait);
	if (result != -EAGAIN)
		fsverity_finish_pending_folio(folio, result == 0);
	return result;
}
EXPORT_SYMBOL_GPL(fsverity_verify_pending_folio);

/**
 * fsverity_verify_pending_folios() - verify a batch of pagecache folios
 * @mapping: the address_space of a verity file
 * @folios: array of referenced, contiguous pagecache folios
 * @nr_folios: number of folios in @folios
 * @nowait: if true, don't sleep or do I/O to read Merkle tree pages
 *
 * Verify the folios in @folios that are pending verification, in batches so
 * that interleaved hashing can be used.  The folios are only trylocked, so the
 * caller must handle the folio that this stops at in the normal way.
 *
 * Context: Process context.  May sleep unless @nowait is true.
 * Return: the number of leading folios in @folios that are now uptodate
 */
unsigned int fsverity_verify_pending_folios(struct address_space *mapping,
					    struct folio **folios,
					    unsigned int nr_folios, bool nowait)
{
	struct inode *inode = mapping->host;
	struct fsverity_info *vi = NULL;
	unsigned int done = 0;

	while (done < nr_folios) {
		struct folio *batch[FS_VERITY_MAX_PENDING_BLOCKS];
		int results[FS_VERITY_MAX_PENDING_BLOCKS];
		unsigned int i = done, n = 0, j;

		while (i < nr_folios && n < ARRAY_SIZE(batch)) {
			struct folio *folio = folios[i];

			if (folio_test_uptodate(folio)) {
				if (n)
					break;
				done = ++i;
				continue;
			}
			if (!fsverity_folio_pending(inode, folio) ||
			    !folio_trylock(folio))
				break;
			if (folio->mapping != mapping) {
				folio_unlock(folio);
				break;
			}
			if (folio_test_uptodate(folio)) {
				folio_unlock(folio);
				if (n)
					break;
				done = ++i;
				continue;
			}
			if (!fsverity_folio_pending(inode, folio)) {
				folio_unlock(folio);
				break;
			}
			batch[n++] = folio;
			i++;
			/* A large folio can fill the hashing pipeline by itself */
			if (folio_test_large(folio))
				break;
		}
		if (n == 0)
			break;

		if (!vi)
			vi = fsverity_get_info(inode);
		if (unlikely(!vi)) {
			/* See fsverity_verify_pending_folio() */
			for (j = 0; j < n; j++)
				folio_unlock(batch[j]);
			break;
		}
		fsverity_verify_folios(vi, batch, n, results, nowait);
		for (j = 0; j < n; j++) {
			if (results[j] != -EAGAIN)
				fsverity_finish_pending_folio(batch[j],
							      results[j] == 0);
			folio_unlock(batch[j]);
		}
		for (j = 0; j < n; j++) {
			if (results[j])
				return done;
			done++;
		}
	}
	return done;
}

/**
 * fsverity_verify_pending_range() - verify cached folios pending verification
 * @mapping: the address_space of a verity file
 * @start: index of the first page to consider
 * @end: index of the last page to consider (inclusive)
 * @nowait: if true, don't sleep or do I/O to read Merkle tree pages
 *
 * Opportunistically verify the cached folios in the given range that are
 * pending verification, stopping at the first gap in the pagecache or at the
 * first folio that can't be verified right away.  This is for when the folios
 * are expected to be accessed soon in a way that doesn't verify them, e.g. by
 * page fault-around, which maps only uptodate folios.
 *
 * Context: Process context.  May sleep unless @nowait is true.
 */
void fsverity_verify_pending_range(struct address_space *mapping,
				   pgoff_t start, pgoff_t end, bool nowait)
{
	struct folio_batch fbatch;
	unsigned int nr, done;

	folio_batch_init(&fbatch);
	while ((nr = filemap_get_folios_contig(mapping, &start, end,
					       &fbatch)) != 0) {
		done = fsverity_verify_pending_folios(mapping, fbatch.folios,
						      nr, nowait);
		folio_batch_release(&fbatch);
		if (done < nr)
			break;
	}
}

/**
 * fsverity_verify_read_folio() - verify a folio after waiting for its read
 * @folio: the referenced, unlocked, non-uptodate pagecache folio
 *
 * This is for use after waiting for a read of @folio to complete, in case the
 * read completed with fsverity_end_read_unverified().
 *
 * Context: Process context.  May sleep.
 * Return: 0 if the folio is now uptodate, AOP_TRUNCATED_PAGE if it was
 *	   truncated, -EINTR if interrupted by a fatal signal, or -EIO otherwise.
 */
int fsverity_verify_read_folio(struct folio *folio)
{
	int err;

	if (!folio_test_need_verify(folio)) {
		/* Pairs with smp_wmb() in fsverity_finish_pending_folio() */
		smp_rmb();
		return folio_test_uptodate(folio) ? 0 : -EIO;
	}
	err = folio_lock_killable(folio);
	if (err)
		return err;
	if (unlikely(!folio->mapping))
		err = AOP_TRUNCATED_PAGE;
	else
		err = fsverity_verify_pending_folio(folio, false);
	folio_unlock(folio);
	return err;
}
