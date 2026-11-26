// SPDX-License-Identifier: GPL-2.0
/* Copyright(c) 2026 Google. */


#include "asm/kvm_pkvm.h"
#include "linux/bitops.h"
#include "pkvm_iommu.h"
#include <linux/hashtable.h>
#include <asm/pkvm_spinlock.h>
#include "pkvm.h"
#include "pkvm/debug.h"
#include "pkvm/memory.h"
#include "pkvm/vmx/ept.h"
#include "../iommu.h"

static DEFINE_HASHTABLE(iommu_domain_hasht, 8);
static DECLARE_BITMAP(iommu_domains_bitmap, PKVM_MAX_DOMAIN_NUM);
static struct dmar_domain iommu_domains[PKVM_MAX_DOMAIN_NUM];
static DEFINE_PKVM_SPINLOCK(iommu_domain_lock);

/*
 * Passthrough domain for implementing passthrough (identity) mode for the host,
 * signified by the default DID (FLPT_DEFAULT_DID). A real passthrough mode
 * (no translation) would allow devices to access all physical memory. So model
 * passthrough mode as a second-stage domain backed by the host EPT instead.
 */
struct dmar_domain pt_domain;

void init_pt_domain(void)
{
	INIT_LIST_HEAD(&pt_domain.cache_tags);
	pkvm_spin_lock_init(&pt_domain.cache_lock);
	pt_domain.qi_batch = &pt_domain._qi_batch;
	pt_domain.pgd = __pkvm_va(pkvm_host_ept_root());
	pt_domain.agaw = level_to_agaw(pkvm_host_ept_level());
}

static struct dmar_domain *__pkvm_get_iommu_domain_locked(void *pgd, bool inc_ref)
{
	struct dmar_domain *domain;

	hash_for_each_possible(iommu_domain_hasht, domain, hnode, (u64)pgd) {
		if (domain->pgd != pgd)
			continue;

		if (inc_ref && WARN_ON_ONCE(!atomic_inc_not_zero(&domain->refcount)))
			return NULL;

		return domain;
	}

	return NULL;
}

static struct dmar_domain *__pkvm_get_iommu_domain(void *pgd)
{
	struct dmar_domain *domain;

	pkvm_spin_lock(&iommu_domain_lock);
	domain = __pkvm_get_iommu_domain_locked(pgd, true);
	pkvm_spin_unlock(&iommu_domain_lock);

	return domain;
}

/*
 * Retrieve the domain without incrementing refcount.
 * This is useful when there is a refcount on the domain which is guaranteed
 * to be >1 (at least one reference).
 */
static struct dmar_domain *__pkvm_get_iommu_domain_noref(void *pgd)
{
	struct dmar_domain *domain;

	pkvm_spin_lock(&iommu_domain_lock);
	domain = __pkvm_get_iommu_domain_locked(pgd, false);
	/*
	 * pgd passed in here is derived from a valid context/pasid entry.
	 * Hence it's a pKVM bug if this pgd can't resolve to a domain.
	 */
	BUG_ON(!domain || atomic_read(&domain->refcount) <= 1);
	pkvm_spin_unlock(&iommu_domain_lock);

	return domain;
}

static void __pkvm_put_iommu_domain(struct dmar_domain *domain)
{
	WARN_ON_ONCE(atomic_dec_if_positive(&domain->refcount) <= 0);
}

/* Domain operations requested by the host must not access a VM's tables. */
static struct dmar_domain *get_host_iommu_domain(void *pgd)
{
	struct dmar_domain *domain = __pkvm_get_iommu_domain(pgd);

	if (domain && domain->owner_vm) {
		__pkvm_put_iommu_domain(domain);
		return NULL;
	}
	return domain;
}

/*
 * Check the domain properties that affect how an IOMMU walks and caches the
 * domain page tables. A domain may be shared by multiple IOMMUs, but only if
 * each IOMMU is compatible with the properties selected at allocation time.
 */
static bool iommu_domain_compatible(struct intel_iommu *iommu,
				    struct dmar_domain *domain)
{
	int addr_width;

	if (domain->agaw < 0 || domain->agaw > level_to_agaw(5))
		return false;

	if (domain->use_first_level) {
		if (!sm_supported(iommu) || !ecap_flts(iommu->ecap))
			return false;

		if ((domain->domain.type == IOMMU_DOMAIN_NESTED) !=
		    pkvm_nested_enabled(iommu))
			return false;

		if (domain->agaw > iommu->agaw)
			return false;
		addr_width = agaw_to_width(iommu->agaw);
	} else {
		addr_width = agaw_to_width(domain->agaw);
		/* A larger supported depth does not imply support for this depth. */
		if (!(cap_sagaw(iommu->cap) & BIT(domain->agaw)))
			return false;
		if (sm_supported(iommu) && !ecap_slts(iommu->ecap))
			return false;

		if (cap_caching_mode(iommu->cap) && !domain->iotlb_sync_map)
			return false;
	}

	if (domain->iommu_superpage >
	    iommu_superpage_capability(iommu, domain->use_first_level))
		return false;

	/* A domain that always flushes also works with a coherent walker. */
	if (domain->iommu_coherency &&
	    !iommu_paging_structure_coherency(iommu))
		return false;

	if (addr_width > cap_mgaw(iommu->cap))
		addr_width = cap_mgaw(iommu->cap);
	if (domain->gaw > addr_width)
		return false;

	return true;
}

static int iommu_domain_get_did(struct intel_iommu *iommu,
				struct dmar_domain *domain)
{
	struct iommu_domain_info *info = &domain->iommu_info[iommu->idx];
	unsigned long ndids, bit;
	u16 did;

	ndids = min_t(unsigned long, cap_ndoms(iommu->cap) - IDA_START_DID,
		      PKVM_MAX_DOMAIN_NUM);

	pkvm_spin_lock(&iommu->did_lock);
	if (!info->refcnt) {
		bit = find_first_zero_bit(iommu->did_map, ndids);
		if (bit >= ndids) {
			pkvm_spin_unlock(&iommu->did_lock);
			pkvm_err("%s: iommu%d: out of domain IDs\n", __func__,
				 iommu->seq_id);
			return -ENOSPC;
		}
		__set_bit(bit, iommu->did_map);
		info->iommu = iommu;
		info->did = IDA_START_DID + bit;
	}
	info->refcnt++;
	did = info->did;
	pkvm_spin_unlock(&iommu->did_lock);

	return did;
}

bool pkvm_iommu_domain_has_did(struct intel_iommu *iommu,
			       struct dmar_domain *domain, u16 did)
{
	struct iommu_domain_info *info = &domain->iommu_info[iommu->idx];
	bool matches;

	if (domain == &pt_domain)
		return did == FLPT_DEFAULT_DID;

	pkvm_spin_lock(&iommu->did_lock);
	matches = info->refcnt && info->did == did;
	pkvm_spin_unlock(&iommu->did_lock);

	return matches;
}

static void iommu_domain_put_did(struct intel_iommu *iommu,
				 struct dmar_domain *domain)
{
	struct iommu_domain_info *info = &domain->iommu_info[iommu->idx];

	pkvm_spin_lock(&iommu->did_lock);
	if (WARN_ON_ONCE(!info->refcnt || info->iommu != iommu)) {
		pkvm_spin_unlock(&iommu->did_lock);
		return;
	}
	if (!--info->refcnt) {
		__clear_bit(info->did - IDA_START_DID, iommu->did_map);
		info->iommu = NULL;
		info->did = 0;
	}
	pkvm_spin_unlock(&iommu->did_lock);
}

struct dmar_domain *pkvm_get_iommu_domain(u64 pgd_gpa,
					  struct intel_iommu *iommu, u16 *did)
{
	struct dmar_domain *domain;
	void *pgd;
	int ret;

	if (!pgd_gpa) {
		*did = FLPT_DEFAULT_DID;
		return &pt_domain;
	}

	pgd = pkvm_host_gpa_to_virt(pgd_gpa);
	domain = get_host_iommu_domain(pgd);
	if (!domain)
		return NULL;

	if (!iommu_domain_compatible(iommu, domain)) {
		pkvm_err("%s: domain[pgd:%p] is incompatible with iommu%d\n",
			 __func__, pgd, iommu->seq_id);
		__pkvm_put_iommu_domain(domain);
		return NULL;
	}

	ret = iommu_domain_get_did(iommu, domain);
	if (ret < 0) {
		__pkvm_put_iommu_domain(domain);
		return NULL;
	}
	*did = ret;

	return domain;
}

struct dmar_domain *pkvm_get_iommu_domain_noref(void *pgd, u16 did)
{
	if (did == FLPT_DEFAULT_DID)
		return &pt_domain;

	return __pkvm_get_iommu_domain_noref(pgd);
}

void pkvm_put_iommu_domain(struct dmar_domain *domain,
			   struct intel_iommu *iommu)
{
	if (domain == &pt_domain)
		return;

	iommu_domain_put_did(iommu, domain);
	__pkvm_put_iommu_domain(domain);
}

static int refill_domain_memcache(struct dmar_domain *domain,
				  struct pkvm_memcache *host_mc)
{
	struct pkvm_memcache *mc = &domain->mc;
	unsigned long min_pages;

	/*
	 * The host expects pKVM to drain the memcache fully and use it until
	 * the domain is freed, as the host itself doesn't store the memcache
	 * in any persistent data structure. This will not result in the
	 * hypervisor's memcache growing endlessly, since the host only
	 * provides a memcache if the hypervisor's memcache doesn't already
	 * have enough pages.
	 */
	min_pages = mc->count + READ_ONCE(host_mc->count);
	return pkvm_refill_memcache(mc, min_pages, host_mc);
}

static void free_domain_memcache(struct dmar_domain *domain,
				 struct pkvm_memcache *teardown_mc)
{
	struct pkvm_memcache *mc = &domain->mc;

	while (mc->count) {
		void *addr = pop_pkvm_memcache_page(mc, pkvm_phys_to_virt);

		push_pkvm_memcache_page(teardown_mc, addr, pkvm_virt_to_host_gpa);
		pkvm_hyp_donate_host(__pkvm_pa(addr), VTD_PAGE_SIZE, false);
	}
}

int pkvm_free_iommu_domain(u64 pgd_gpa, struct pkvm_memcache *teardown_mc,
			   struct pkvm_vm *owner)
{
	void *pgd = pkvm_host_gpa_to_virt(pgd_gpa);
	struct dmar_domain *domain;

	pkvm_spin_lock(&iommu_domain_lock);

	domain = __pkvm_get_iommu_domain_locked(pgd, false);
	if (!domain) {
		pkvm_spin_unlock(&iommu_domain_lock);
		pkvm_err("%s: no domain exist for pgd: %p\n", __func__, pgd);
		return -EINVAL;
	}

	if (domain->owner_vm != owner) {
		pkvm_spin_unlock(&iommu_domain_lock);
		return -EPERM;
	}

	if (atomic_cmpxchg(&domain->refcount, 1, 0) != 1) {
		pkvm_err("%s: domain[pgd:%p] has users, refcount %d\n",
			 __func__, domain->pgd, atomic_read(&domain->refcount));
		pkvm_spin_unlock(&iommu_domain_lock);
		return -EBUSY;
	}

	/*
	 * Remove the domain from the hash list while still holding the lock,
	 * to prevent someone else from getting this domain while freeing it.
	 */
	hash_del(&domain->hnode);

	pkvm_spin_unlock(&iommu_domain_lock);

	if (domain->domain.type != IOMMU_DOMAIN_NESTED) {
		/*
		 * Cover every root entry's full span so the unmap walker also frees
		 * child tables when GAW covers only part of a root entry.
		 */
		if (domain->agaw != -1)
			domain_unmap(domain, 0,
				     DOMAIN_MAX_PFN(agaw_to_width(domain->agaw)), NULL);

		free_domain_memcache(domain, teardown_mc);
		/*
		 * pgd was not allocated through memcache, but its safe to return to
		 * memcache as the teardown mc frees it the same way host driver frees
		 * the pages.
		 */
		push_pkvm_memcache_page(teardown_mc, domain->pgd, pkvm_virt_to_host_gpa);
		pkvm_hyp_donate_host(__pkvm_pa(domain->pgd), VTD_PAGE_SIZE, false);
	}

	pkvm_dbg("%s: freeing domain[pgd: %p], freed pages: %lu\n",
		 __func__, domain->pgd, teardown_mc->count);

	pkvm_spin_lock(&iommu_domain_lock);
	__clear_bit(domain->index, iommu_domains_bitmap);
	memset(domain, 0, sizeof(struct dmar_domain));
	pkvm_spin_unlock(&iommu_domain_lock);

	return 0;
}

struct dmar_domain *pkvm_alloc_iommu_domain(struct alloc_domain_data *data,
					    bool need_iotlb_sync_map,
					    struct pkvm_vm *owner_vm)
{
	void *pgd = pkvm_host_gpa_to_virt(data->pgd_gpa);
	struct dmar_domain *domain;
	unsigned long index;

	pkvm_spin_lock(&iommu_domain_lock);
	domain = __pkvm_get_iommu_domain_locked(pgd, false);
	if (unlikely(domain)) {
		pkvm_spin_unlock(&iommu_domain_lock);
		return ERR_PTR(-EEXIST);
	}

	index = find_first_zero_bit(iommu_domains_bitmap, PKVM_MAX_DOMAIN_NUM);
	if (index < PKVM_MAX_DOMAIN_NUM) {
		__set_bit(index, iommu_domains_bitmap);
		domain = &iommu_domains[index];
		INIT_LIST_HEAD(&domain->cache_tags);
		domain->owner_vm = owner_vm;
		domain->pgd = pgd;
		domain->use_first_level = data->use_first_level;
		domain->iommu_superpage = data->iommu_superpage;
		domain->iommu_coherency = data->iommu_coherency;
		domain->iotlb_sync_map = need_iotlb_sync_map;
		domain->agaw = data->agaw;
		domain->gaw = data->gaw;
		domain->max_addr = data->max_addr;
		domain->index = index;
		domain->qi_batch = &domain->_qi_batch;
		if (data->pkvm_nested) {
			domain->domain.type = IOMMU_DOMAIN_NESTED;
			domain->s2_domain = &pt_domain;
			domain->s1_cfg.pgtbl_addr = pkvm_host_gpa_to_phys(data->pgd_gpa);
			domain->s1_cfg.addr_width = agaw_to_width(domain->agaw);
		}
		atomic_set(&domain->refcount, 1);
		pkvm_spin_lock_init(&domain->lock);
		pkvm_spin_lock_init(&domain->cache_lock);
		hash_add(iommu_domain_hasht, &domain->hnode, (u64)pgd);
		pkvm_dbg("%s: allocated domain pgd: %p\n", __func__, pgd);
	} else {
		domain = ERR_PTR(-ENOMEM);
	}
	pkvm_spin_unlock(&iommu_domain_lock);

	return domain;
}

static int iommu_domain_map(struct domain_map_data *data,
			    struct pkvm_vm *owner, unsigned long *need_mc_pages)
{
	struct dmar_domain *domain;
	u64 iova, phys, size, end;
	int ret;

	if (!data->nr_pages)
		return -EINVAL;

	/* Check for possible overflows that may have security implications */
	if (check_shl_overflow(data->iov_pfn, VTD_PAGE_SHIFT, &iova))
		return -EINVAL;
	if (check_shl_overflow(data->phys_pfn, VTD_PAGE_SHIFT, &phys))
		return -EINVAL;
	if (check_mul_overflow(data->nr_pages, VTD_PAGE_SIZE, &size))
		return -EINVAL;
	if (check_add_overflow(iova, size, &end))
		return -EINVAL;
	if (check_add_overflow(phys, size, &end))
		return -EINVAL;

	domain = __pkvm_get_iommu_domain(pkvm_host_gpa_to_virt(data->pgd_gpa));
	if (!domain) {
		pkvm_err("%s: failed to get the domain [pgd:%llx]\n",
			 __func__, data->pgd_gpa);
		return -EINVAL;
	}

	if (domain->domain.type == IOMMU_DOMAIN_NESTED) {
		pkvm_err("%s: map not supported for nested domain [pgd:%llx]\n",
			 __func__, data->pgd_gpa);
		ret = -EINVAL;
		goto out_put_domain;
	}

	pkvm_spin_lock(&domain->lock);
	if (domain->owner_vm != owner) {
		ret = -EPERM;
		goto out_unlock;
	}
	if (domain->agaw < 0) {
		ret = -ENODEV;
		goto out_unlock;
	}
	/* AGAW describes the tree; GAW may impose a smaller DMA aperture. */
	if (owner && iova + size - 1 > __DOMAIN_MAX_ADDR(domain->gaw)) {
		ret = -EINVAL;
		goto out_unlock;
	}
	if (data->mc.count) {
		ret = refill_domain_memcache(domain, &data->mc);
		if (ret) {
			pkvm_err("%s: failed to refill memcache for domain[pgd: %p] (err=%d)\n",
				 __func__, domain->pgd, ret);
			goto out_unlock;
		}
	}
	if (domain->mc.count < __pkvm_pgtable_max_pages(data->nr_pages)) {
		ret = -ENOMEM;
		if (need_mc_pages) {
			*need_mc_pages = __pkvm_pgtable_max_pages(data->nr_pages);
			ret = -E2BIG;
		}
		goto out_unlock;
	}

	ret = domain_map(domain, data->iov_pfn, data->phys_pfn,
			 data->nr_pages, data->prot, 0);

out_unlock:
	pkvm_spin_unlock(&domain->lock);
out_put_domain:
	__pkvm_put_iommu_domain(domain);

	return ret;
}

int pkvm_iommu_domain_map(struct domain_map_data *in, struct domain_map_data *out)
{
	int ret = iommu_domain_map(in, NULL, NULL);

	*out = *in;
	return ret;
}

int pkvm_iommu_domain_unmap(u64 pgd_gpa, u64 start_pfn, u64 last_pfn)
{
	struct dmar_domain *domain;
	int ret = 0;

	domain = get_host_iommu_domain(pkvm_host_gpa_to_virt(pgd_gpa));
	if (!domain) {
		pkvm_err("%s, failed to get the domain [pgd:%llx]\n",
			 __func__, pgd_gpa);
		return -EINVAL;
	}

	if (domain->domain.type == IOMMU_DOMAIN_NESTED) {
		pkvm_err("%s: unmap not supported for nested domain [pgd:%llx]\n",
			 __func__, pgd_gpa);
		ret = -EINVAL;
		goto out_put_domain;
	}

	pkvm_spin_lock(&domain->lock);
	domain_unmap(domain, start_pfn, last_pfn, NULL);
	pkvm_spin_unlock(&domain->lock);

out_put_domain:
	__pkvm_put_iommu_domain(domain);

	return ret;
}

/* Flush IOMMU caches for the domain identified by the given pgd_gpa. */
int pkvm_iommu_domain_flush(u64 pgd_gpa, u64 start, u64 last, bool ih)
{
	struct dmar_domain *domain;

	if (start > last) {
		pkvm_err("%s: invalid flush range [%llx, %llx]\n",
			 __func__, start, last);
		return -EINVAL;
	}

	domain = get_host_iommu_domain(pkvm_host_gpa_to_virt(pgd_gpa));
	if (!domain) {
		pkvm_err("%s, failed to get the domain [pgd:%llx]\n",
			 __func__, pgd_gpa);
		return -EINVAL;
	}

	/*
	 * Guard against integer overflow and shift-by-64 UB on huge ranges in
	 * calculate_psi_aligned_address() and qi_desc_piotlb(). With newer
	 * kernels this check is not needed anymore, since commits e36ee89679f4
	 * ("iommu/vt-d: Pass size_order to qi_desc_piotlb() not npages") and
	 * 9785df3fd670 ("iommu/vt-d: Simplify calculate_psi_aligned_address()").
	 */
	if (last > domain->max_addr && !(start == 0 && last == ULONG_MAX)) {
		pkvm_err("%s: invalid flush range [%llx, %llx] for domain [pgd:%llx, max_addr:%llx]\n",
			 __func__, start, last, pgd_gpa, domain->max_addr);
		__pkvm_put_iommu_domain(domain);
		return -EINVAL;
	}

	cache_tag_flush_range(domain, start, last, ih);
	__pkvm_put_iommu_domain(domain);

	return 0;
}

/* Caller holds a VM reference throughout acquisition or release. */
static struct dmar_domain *get_guest_iommu_domain(struct pkvm_vm *vm)
{
	struct dmar_domain *domain;

	if (!pkvm_is_protected_vm(&vm->kvm))
		return ERR_PTR(-EPERM);
	if (!vm->dma_domain)
		return ERR_PTR(-ENODEV);

	domain = __pkvm_get_iommu_domain(vm->dma_domain->pgd);
	if (!domain)
		return ERR_PTR(-ENODEV);
	if (domain->owner_vm != vm) {
		__pkvm_put_iommu_domain(domain);
		return ERR_PTR(-EPERM);
	}
	return domain;
}

int pkvm_guest_iommu_domain_get_iova_bits(struct pkvm_vm *vm)
{
	struct dmar_domain *domain = get_guest_iommu_domain(vm);
	int ret;

	if (IS_ERR(domain))
		return PTR_ERR(domain);

	pkvm_spin_lock(&domain->lock);
	ret = domain->agaw < 0 ? -ENODEV : domain->gaw;
	pkvm_spin_unlock(&domain->lock);
	__pkvm_put_iommu_domain(domain);
	return ret;
}

/* The caller holds a reference to the VM-owned domain. */
static int pkvm_guest_iommu_configure_domain(struct dmar_domain *domain,
					     struct intel_iommu *iommu)
{
	int agaw, gaw, ret = 0;

	pkvm_spin_lock(&domain->lock);
	if (domain->agaw >= 0) {
		if (!iommu_domain_compatible(iommu, domain))
			ret = -EOPNOTSUPP;
		goto unlock;
	}

	/* Use the host EPT depth selected from CPU and common IOMMU support. */
	agaw = level_to_agaw(pkvm_host_ept_level());
	if (agaw < level_to_agaw(4) || agaw > level_to_agaw(5) ||
	    !(cap_sagaw(iommu->cap) & BIT(agaw)) ||
	    (sm_supported(iommu) && !ecap_slts(iommu->ecap))) {
		ret = -EOPNOTSUPP;
		goto unlock;
	}
	gaw = min_t(int, agaw_to_width(agaw), cap_mgaw(iommu->cap));
	if (gaw < VTD_PAGE_SHIFT) {
		ret = -EOPNOTSUPP;
		goto unlock;
	}

	domain->use_first_level = false;
	domain->iommu_superpage = 0;
	/* Keep these conservative policies fixed as more devices are added. */
	domain->iommu_coherency = false;
	domain->iotlb_sync_map = true;
	domain->gaw = gaw;
	domain->max_addr = __DOMAIN_MAX_ADDR(gaw);
	domain_flush_cache(domain, domain->pgd, VTD_PAGE_SIZE);
	/* Publish readiness under the same lock used by map/unmap. */
	domain->agaw = agaw;
unlock:
	pkvm_spin_unlock(&domain->lock);
	return ret;
}

/* Caller holds devices_lock across attachment and assignment publication. */
int pkvm_guest_iommu_attach_device(struct pkvm_vm *vm, u16 bdf,
				   union vm_device_assign_data pdata,
				   void **platform_data)
{
	/* Require the registered IOMMU's MMIO base address. */
	struct intel_iommu *iommu = iommu_from_phys(pdata.iommu_phys);
	struct dmar_domain *domain;
	int did, ret;

	if (!iommu || iommu->reg_phys != pdata.iommu_phys) {
		pkvm_err("%s: Invalid IOMMU 0x%llx\n", __func__, pdata.iommu_phys);
		return -EINVAL;
	}

	domain = get_guest_iommu_domain(vm);
	if (IS_ERR(domain))
		return PTR_ERR(domain);

	did = iommu_domain_get_did(iommu, domain);
	if (did < 0) {
		__pkvm_put_iommu_domain(domain);
		return did;
	}

	ret = pkvm_guest_iommu_configure_domain(domain, iommu);
	if (ret)
		goto put_binding;

	pkvm_spin_lock(&domain->lock);
	if (!iommu_domain_compatible(iommu, domain))
		ret = -EINVAL;
	else
		ret = pkvm_iommu_replace_context(domain, iommu, did, bdf);
	pkvm_spin_unlock(&domain->lock);
	if (ret)
		goto put_binding;

	*platform_data = iommu;

	/* The installed context owns the domain and DID references. */
	return 0;

put_binding:
	pkvm_put_iommu_domain(domain, iommu);
	return ret;
}

static int guest_check_context(struct device_domain_info *info,
			       struct dmar_domain *domain)
{
	struct context_entry *context;
	phys_addr_t root;
	u16 did;

	context = iommu_context_addr(info->iommu, info->bus, info->devfn, 0);
	if (!context || !context_present(context))
		return -ENOENT;

	if (sm_supported(info->iommu)) {
		struct pasid_dir_entry *dir = phys_to_virt(context->lo & VTD_PAGE_MASK);
		struct pasid_entry *pte = pkvm_pasid_get_pte(dir, IOMMU_NO_PASID);

		if (!pte || pasid_pte_get_pgtt(pte) != PASID_ENTRY_PGTT_SL_ONLY)
			return -EPERM;
		did = pasid_get_domain_id(pte);
		root = pasid_get_slptr(pte);
	} else {
		did = context_domain_id(context);
		root = context->lo & VTD_PAGE_MASK;
	}

	if (root != __pkvm_pa(domain->pgd) ||
	    !pkvm_iommu_domain_has_did(info->iommu, domain, did))
		return -EPERM;

	return 0;
}

/* Caller holds devices_lock; host context changes cannot race this sequence. */
int pkvm_guest_iommu_detach_device(struct pkvm_vm *vm, u16 bdf,
				   void *platform_data)
{
	struct intel_iommu *iommu = platform_data;
	struct device_domain_info info = {
		.iommu = iommu, .bus = PCI_BUS_NUM(bdf), .devfn = bdf & 0xff,
	};
	struct dmar_domain *domain;
	struct dmar_domain *pasid_domain = NULL, *ce_domain;
	int ret;

	if (!iommu) {
		pkvm_err("%s: Invalid IOMMU\n", __func__);
		return -EINVAL;
	}

	domain = get_guest_iommu_domain(vm);
	if (IS_ERR(domain))
		return PTR_ERR(domain);

	pkvm_spin_lock(&domain->lock);
	pkvm_spin_lock(&iommu->lock);
	ret = guest_check_context(&info, domain);
	pkvm_spin_unlock(&iommu->lock);
	if (ret) {
		/* A completely cleared context has already been reclaimed. */
		if (ret == -ENOENT)
			ret = 0;
		goto unlock_domain;
	}

	if (sm_supported(iommu)) {
		struct pkvm_device dev = { .info = &info };
		intel_pasid_tear_down_entry(iommu, &dev, IOMMU_NO_PASID, false,
					    &pasid_domain);
	}

	domain_context_clear_one(&info, info.bus, info.devfn, &ce_domain);

	/*
	 * The guest binding and context have been invalidated. With CM=1,
	 * invalidate cached non-present PASID entries under reserved DID 0
	 * and their dependent IOTLB entries.
	 *
	 * PASID pages have already been returned to the host. The caller must
	 * have quiesced the device and drained outstanding DMA and translation
	 * walks, and must keep it quiescent until these invalidations complete.
	 */
	if (sm_supported(iommu) && cap_caching_mode(iommu->cap)) {
		qi_flush_pasid_cache(iommu, 0, QI_PC_ALL_PASIDS, 0);
		iommu->flush.flush_iotlb(iommu, 0, 0, 0, DMA_TLB_DSI_FLUSH);
	}

	if (pasid_domain)
		pkvm_put_iommu_domain(pasid_domain, iommu);
	if (ce_domain)
		pkvm_put_iommu_domain(ce_domain, iommu);
unlock_domain:
	pkvm_spin_unlock(&domain->lock);
	__pkvm_put_iommu_domain(domain);
	return ret;
}

int pkvm_guest_iommu_init_domain(struct pkvm_vm *vm, phys_addr_t pgd_pa)
{
	struct dmar_domain *domain;
	struct alloc_domain_data data;
	int ret;

	if (!vm)
		return -EINVAL;

	if (!pkvm_is_protected_vm(&vm->kvm)) {
		/* Per-VM domain is only used by pVMs */
		return 0;
	}

	if (!pgd_pa)
		return -EINVAL;

	ret = pkvm_host_donate_hyp(pgd_pa, PAGE_SIZE, true);
	if (ret)
		return ret;

	memset(&data, 0, sizeof(data));
	data.pgd_gpa = pgd_pa;
	data.use_first_level = false;

	domain = pkvm_alloc_iommu_domain(&data, true, vm);
	if (IS_ERR(domain)) {
		pkvm_err("%s: domain alloc failed for protected VM (err=%ld)\n",
			 __func__, PTR_ERR(domain));
		pkvm_hyp_donate_host(pgd_pa, PAGE_SIZE, false);
		return PTR_ERR(domain);
	}
	domain->agaw = -1;
	vm->dma_domain = domain;

	return 0;
}

int pkvm_guest_iommu_free_domain(struct pkvm_vm *vm, struct pkvm_memcache *mc)
{
	struct pkvm_memcache dummy = {};
	int ret;

	if (!vm) {
		return -EINVAL;
	}

	if (!pkvm_is_protected_vm(&vm->kvm)) {
		/* Per-VM domain is only used by pVMs */
		return 0;
	}

	if (!mc) {
		mc = &dummy;
	}

	ret = pkvm_free_iommu_domain(pkvm_virt_to_host_gpa(vm->dma_domain->pgd), mc, vm);
	if (!ret)
		vm->dma_domain = NULL;

	return ret;
}

/* Bound the number of pages processed by a guest DMA map or unmap hypercall. */
#define PKVM_GUEST_DMA_MAX_PAGES	64UL

int pkvm_guest_iommu_refill_memcache(u64 vm_handle, struct pkvm_memcache *host_mc)
{
	struct pkvm_memcache incoming = { 0 };
	struct dmar_domain *domain;
	struct pkvm_vm *vm;
	void *page;
	int ret = -EINVAL;

	if (vm_handle > INT_MAX ||
	    host_mc->count > __pkvm_pgtable_max_pages(PKVM_GUEST_DMA_MAX_PAGES))
		return -EINVAL;
	vm = pkvm_get_vm(vm_handle);
	if (!vm)
		return -EINVAL;
	if (!pkvm_is_protected_vm(&vm->kvm) || !vm->dma_domain)
		goto put_vm;

	domain = __pkvm_get_iommu_domain(vm->dma_domain->pgd);
	if (!domain)
		goto put_vm;
	if (domain->owner_vm != vm) {
		ret = -EPERM;
		goto put_domain;
	}

	/* DMA tables belonging to a guest remain private to hyp. */
	host_mc->flags &= ~PKVM_MC_DONATE_SHARE_RO;
	ret = pkvm_refill_memcache(&incoming, host_mc->count, host_mc);

	/* Donation takes ownership locks; merge only after dropping them. */
	pkvm_spin_lock(&domain->lock);
	while ((page = pop_pkvm_memcache_page(&incoming, pkvm_phys_to_virt)))
		push_pkvm_memcache_page(&domain->mc, page, pkvm_virt_to_phys);
	pkvm_spin_unlock(&domain->lock);
	/* Keep successfully donated pages even if a later donation failed. */
put_domain:
	__pkvm_put_iommu_domain(domain);
put_vm:
	pkvm_put_vm(vm);
	return ret;
}

int pkvm_guest_iommu_domain_map(struct pkvm_vm *vm, u64 iova, u64 gpa, u64 size,
				u64 prot, u64 *mapped,
				unsigned long *need_mc_pages)
{
	struct domain_map_data d = { 0 };
	unsigned long phys;
	unsigned long pinned_size;
	int ret;

	*mapped = 0;
	*need_mc_pages = 0;

	if (!size || !IS_ALIGNED(iova | gpa | size, VTD_PAGE_SIZE) ||
	    iova + size < iova || gpa + size < gpa)
		return -EINVAL;

	/* We accept IOMMU_CACHE, because ordinary DMA on x86 is coherent. */
	if (!(prot & (IOMMU_READ | IOMMU_WRITE)) ||
	    (prot & ~(IOMMU_READ | IOMMU_WRITE | IOMMU_CACHE)))
		return -EINVAL;

	/* Must be protected guest domain */
	if (!vm->dma_domain)
		return -ENODEV;

	size = min_t(u64, size, PKVM_GUEST_DMA_MAX_PAGES * VTD_PAGE_SIZE);
	ret = pkvm_guest_use_dma(vm, gpa, size, &phys, &pinned_size);
	if (ret)
		return ret;

	d.pgd_gpa = pkvm_virt_to_host_gpa(vm->dma_domain->pgd);
	d.iov_pfn = iova >> VTD_PAGE_SHIFT;
	d.phys_pfn = phys >> VTD_PAGE_SHIFT;
	if (prot & IOMMU_READ)
		d.prot |= DMA_PTE_READ;
	if (prot & IOMMU_WRITE)
		d.prot |= DMA_PTE_WRITE;
	d.nr_pages = pinned_size >> VTD_PAGE_SHIFT;
	ret = iommu_domain_map(&d, vm, need_mc_pages);
	if (ret)
		pkvm_guest_unuse_dma(phys, pinned_size);
	else
		*mapped = pinned_size;

	return ret;
}

/* Caller holds domain->lock. Guest domains use 4 KiB leaves. */
static int guest_unmap_pages(struct dmar_domain *domain, u64 iova, u64 size,
			    u64 *unmapped)
{
	unsigned long start_pfn = iova >> VTD_PAGE_SHIFT;
	unsigned long max_pfn = DOMAIN_MAX_PFN(domain->gaw);
	struct dma_pte *pte = NULL;
	unsigned long nr_pages, pages;
	int level, ret = -ENOENT;

	if (start_pfn > max_pfn)
		return -EINVAL;

	nr_pages = min_t(u64, size >> VTD_PAGE_SHIFT, PKVM_GUEST_DMA_MAX_PAGES);
	nr_pages = min(nr_pages, max_pfn - start_pfn + 1);
	for (pages = 0; pages < nr_pages; pages++) {
		if (!pte || first_pte_in_page(pte))
			pte = dma_pfn_level_pte(domain, start_pfn + pages, 1, &level);
		if (!pte || !dma_pte_present(pte))
			break;
		if (dma_pte_superpage(pte)) {
			ret = -EOPNOTSUPP;
			break;
		}
		pte++;
	}
	if (!pages)
		return ret;

	domain_unmap(domain, start_pfn, start_pfn + pages - 1, NULL);
	*unmapped = nrpages_to_size(pages);
	return 0;
}

int pkvm_guest_iommu_domain_unmap(struct pkvm_vm *vm, u64 iova, u64 size,
				  u64 *unmapped)
{
	struct dmar_domain *domain;
	int ret;

	*unmapped = 0;
	if (!size || !IS_ALIGNED(iova | size, VTD_PAGE_SIZE) ||
	    iova + size < iova)
		return -EINVAL;
	if (!vm->dma_domain)
		return -ENODEV;

	domain = __pkvm_get_iommu_domain(vm->dma_domain->pgd);
	if (!domain)
		return -ENODEV;
	pkvm_spin_lock(&domain->lock);
	if (domain->owner_vm != vm)
		ret = -EPERM;
	else if (domain->agaw < 0)
		ret = -ENODEV;
	else
		ret = guest_unmap_pages(domain, iova, size, unmapped);
	pkvm_spin_unlock(&domain->lock);
	__pkvm_put_iommu_domain(domain);
	return ret;
}
