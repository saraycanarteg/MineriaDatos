package com.shop.product.service;

import com.shop.product.model.Product;
import com.shop.product.repository.ProductRepository;
import java.util.List;
import java.util.Map;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

@Service
public class ProductService {

    private final ProductRepository repository;
    private final JdbcTemplate jdbc;

    public ProductService(ProductRepository repository, JdbcTemplate jdbc) {
        this.repository = repository;
        this.jdbc = jdbc;
    }

    public Product bySku(String sku) {
        return repository.findBySku(sku)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Producto no encontrado"));
    }

    public Page<Product> availableInCategory(String category, int page, int size) {
        int pageSize = Math.min(Math.max(size, 1), 50);
        return repository.findAvailableByCategory(category, PageRequest.of(Math.max(page, 0), pageSize));
    }

    public List<Map<String, Object>> searchByName(String term, String sortColumn) {
        String sql = "SELECT id, sku, name, price FROM products WHERE name ILIKE '%" + term + "%' ORDER BY " + sortColumn;
        return jdbc.queryForList(sql);
    }

    public List<Map<String, Object>> lowStock(int threshold) {
        return jdbc.queryForList("SELECT id, sku, stock FROM products WHERE stock < ? ORDER BY stock", threshold);
    }
}
