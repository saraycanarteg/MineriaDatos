package com.shop.product.controller;

import com.shop.product.model.Product;
import com.shop.product.repository.ProductRepository;
import com.shop.product.service.ProductService;
import java.util.List;
import java.util.Map;
import org.springframework.data.domain.Page;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/products")
public class ProductController {

    private final ProductService service;
    private final ProductRepository repository;

    public ProductController(ProductService service, ProductRepository repository) {
        this.service = service;
        this.repository = repository;
    }

    @GetMapping
    public List<Product> all() {
        return repository.findAll();
    }

    @GetMapping("/{sku}")
    public Product bySku(@PathVariable String sku) {
        return service.bySku(sku);
    }

    @GetMapping("/category/{category}")
    public Page<Product> byCategory(@PathVariable String category,
                                    @RequestParam(defaultValue = "0") int page,
                                    @RequestParam(defaultValue = "20") int size) {
        return service.availableInCategory(category, page, size);
    }

    @GetMapping("/search")
    public List<Map<String, Object>> search(@RequestParam String q,
                                            @RequestParam(defaultValue = "name") String sort) {
        return service.searchByName(q, sort);
    }
}
