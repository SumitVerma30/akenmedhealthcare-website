const grid=document.querySelector('#catalogue-grid');
const search=document.querySelector('#product-search');
const category=document.querySelector('#category-filter');
const count=document.querySelector('#result-count');
const empty=document.querySelector('#catalogue-empty');
let allProducts=[];

function card(product,index){
  const article=document.createElement('article');article.className='product-card';
  const imageWrap=document.createElement('div');imageWrap.className='product-image-wrap';
  const image=document.createElement('img');image.src=product.image_path;image.alt=`${product.name} product artwork`;image.loading='lazy';
  image.onerror=()=>{image.alt=`Image unavailable for ${product.name}`;imageWrap.classList.add('image-unavailable');};
  imageWrap.append(image);
  const number=document.createElement('span');number.className='product-number';number.textContent=`MEDICINES / ${String(index+1).padStart(2,'0')}`;
  const name=document.createElement('h3');name.textContent=product.name;
  const ingredient=document.createElement('p');ingredient.className='product-ingredient';ingredient.textContent=product.ingredient;
  const tags=document.createElement('div');tags.className='product-tags';
  [product.category,product.dosage_form,product.prescription_required?'Prescription review':'Professional enquiry'].forEach(value=>{if(!value)return;const tag=document.createElement('span');tag.className='product-tag';tag.textContent=value;tags.append(tag);});
  const link=document.createElement('a');link.className='product-card-link';link.href=`/product/${encodeURIComponent(product.slug)}`;link.innerHTML='<span>Product details</span><span>↗</span>';
  article.append(imageWrap,number,name,ingredient,tags,link);return article;
}
function render(){
  const query=search.value.trim().toLowerCase();
  const selected=category.value||'Medicines';
  const rows=allProducts.filter(product=>(selected==='all'||product.category===selected)&&(!query||[product.name,product.ingredient,product.category,product.dosage_form].join(' ').toLowerCase().includes(query)));
  grid.replaceChildren();rows.forEach((product,index)=>grid.append(card(product,index)));
  count.textContent=`${rows.length} of ${allProducts.length} product${allProducts.length===1?'':'s'} shown`;
  empty.hidden=rows.length>0;
  grid.hidden=rows.length===0;
}
function populateCategories(categories){
  const unique=[...new Set(['Medicines',...categories].filter(Boolean))];
  category.replaceChildren();
  for(const value of ['Medicines','all',...unique.filter(value=>value!=='Medicines')]){
    const option=document.createElement('option');option.value=value;option.textContent=value==='all'?'All categories':value;category.append(option);
  }
  category.value='Medicines';
}
async function loadProducts(){
  count.textContent='Loading the medicines catalogue…';
  grid.hidden=false;empty.hidden=true;
  try{
    const response=await window.akenmedApi('/api/products');
    allProducts=Array.isArray(response.products)?response.products:[];
    populateCategories(Array.isArray(response.categories)?response.categories:[]);
    if(!allProducts.length){
      grid.replaceChildren();grid.hidden=true;empty.hidden=false;
      empty.textContent='No published medicines are available yet. Please check back soon.';
      count.textContent='0 products shown';return;
    }
    render();
  }catch(error){
    grid.replaceChildren();grid.hidden=true;empty.hidden=false;
    empty.textContent='We could not load the medicines catalogue. Please refresh the page or try again shortly.';
    count.textContent='Catalogue temporarily unavailable';
    console.error('Akenmed product catalogue could not be loaded:',error);
  }
}
search.addEventListener('input',render);
category.addEventListener('change',render);
loadProducts();
