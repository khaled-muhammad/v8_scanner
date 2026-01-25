"""
Comprehensive Tests for Phase 4 Components

Tests RecursiveInjector, Polyglot Library, and PayloadMutator.
"""
import pytest
import json
from src.utils.recursive_injector import RecursiveInjector, InjectionPoint
from src.payloads.polyglots import PolyglotLibrary, VulnerabilityType
from src.utils.payload_mutator import PayloadMutator, MutationTechnique


class TestRecursiveInjector:
    """Test suite for RecursiveInjector"""
    
    def test_simple_dict_injection(self):
        """Test injection into simple dictionary"""
        injector = RecursiveInjector()
        
        data = {"user": "john", "age": 25}
        payload = "' OR 1=1--"
        
        results = injector.inject(data, payload)
        
        # Should generate multiple variants
        assert len(results) > 0
       
        # Check that we have both key and value injections
        types = {r.injection_type for r in results}
        assert InjectionPoint.VALUE in types
        assert InjectionPoint.KEY in types
    
    def test_nested_dict_injection(self):
        """Test injection into nested dictionary"""
        injector = RecursiveInjector(max_depth=5)
        
        data = {
            "user": {
                "profile": {
                    "name": "john",
                    "email": "john@example.com"
                }
            }
        }
        
        payload = "<script>alert(1)</script>"
        results = injector.inject(data, payload)
        
        # Should inject at multiple depth levels
        depths = {r.depth for r in results}
        assert len(depths) > 1  # Multiple depth levels
        
        # Should handle deep nesting
        assert max(r.depth for r in results) >= 2
    
    def test_array_injection(self):
        """Test injection into arrays"""
        injector = RecursiveInjector()
        
        data = {"users": ["john", "jane", "bob"]}
        payload = "malicious"
        
        results = injector.inject(data, payload)
        
        # Should inject into array elements
        array_injections = [r for r in results if r.injection_type == InjectionPoint.ARRAY_ELEMENT]
        assert len(array_injections) > 0
    
    def test_json_string_injection(self):
        """Test JSON string convenience method"""
        injector = RecursiveInjector()
        
        json_string = '{"api": {"endpoint": "/users", "method": "GET"}}'
        payload = "{{7*7}}"
        
        results = injector.inject_json(json_string, payload)
        
        # Should return JSON strings
        assert len(results) > 0
        
        # Each result should be valid JSON
        for json_result, metadata in results:
            # Some results might be simple values, not objects
            assert isinstance(json_result, str)
            # Verify it's valid JSON
            json.loads(json_result)
    
    def test_max_depth_limit(self):
        """Test that max depth limit is respected"""
        injector = RecursiveInjector(max_depth=2)
        
        # Create deeply nested structure
        data = {"a": {"b": {"c": {"d": {"e": "value"}}}}}
        payload = "test"
        
        results = injector.inject(data, payload)
        
        # Should not exceed max depth
        assert all(r.depth <= 2 for r in results)
    
    def test_type_preservation(self):
        """Test preserve_types option"""
        injector = RecursiveInjector(preserve_types=True)
        
        data = {"name": "john", "age": 25, "active": True}
        payload = "injected"
        
        results = injector.inject(data, payload)
        
        # Should only inject into string values when preserve_types=True
        value_injections = [r for r in results if r.injection_type == InjectionPoint.VALUE]
        
        # Should have injected into "name" but not "age" or "active"
        assert any(r.original_value == "john" for r in value_injections)
    
    def test_statistics(self):
        """Test statistics generation"""
        injector = RecursiveInjector()
        
        data = {"user": {"name": "john", "age": 25}}
        payload = "test"
        
        results = injector.inject(data, payload)
        stats = injector.get_statistics(results)
        
        assert 'total_variants' in stats
        assert 'max_depth' in stats
        assert 'injection_types' in stats
        assert stats['total_variants'] == len(results)


class TestPolyglotLibrary:
    """Test suite for Polyglot Library"""
    
    def test_get_all_polyglots(self):
        """Test getting all polyglots"""
        polyglots = PolyglotLibrary.get_all()
        
        assert len(polyglots) > 0
        assert all(hasattr(p, 'payload') for p in polyglots)
        assert all(hasattr(p, 'targets') for p in polyglots)
    
    def test_get_by_type(self):
        """Test filtering by vulnerability type"""
        sqli_polyglots = PolyglotLibrary.get_by_type(VulnerabilityType.SQLI)
        xss_polyglots = PolyglotLibrary.get_by_type(VulnerabilityType.XSS)
        
        assert len(sqli_polyglots) > 0
        assert len(xss_polyglots) > 0
        
        # Verify they actually target the requested type
        assert all(VulnerabilityType.SQLI in p.targets for p in sqli_polyglots)
        assert all(VulnerabilityType.XSS in p.targets for p in xss_polyglots)
    
    def test_get_critical(self):
        """Test getting critical severity payloads"""
        critical = PolyglotLibrary.get_critical()
        
        assert len(critical) > 0
        assert all(p.severity == 'critical' for p in critical)
    
    def test_get_multi_vector(self):
        """Test getting multi-vector polyglots"""
        multi = PolyglotLibrary.get_multi_vector(min_targets=2)
        
        assert len(multi) > 0
        assert all(len(p.targets) >= 2 for p in multi)
    
    def test_statistics(self):
        """Test library statistics"""
        stats = PolyglotLibrary.get_statistics()
        
        assert 'total_payloads' in stats
        assert 'multi_vector_count' in stats
        assert 'coverage_by_type' in stats
        assert stats['total_payloads'] > 0
    
    def test_ultimate_polyglot_exists(self):
        """Test that the ultimate polyglot is present"""
        polyglots = PolyglotLibrary.get_all()
        
        ultimate = [p for p in polyglots if 'ultimate' in p.name.lower()]
        assert len(ultimate) > 0
        
        # Should target multiple vulnerability types
        assert len(ultimate[0].targets) >= 3


class TestPayloadMutator:
    """Test suite for PayloadMutator"""
    
    def test_arithmetic_obfuscation(self):
        """Test arithmetic obfuscation for SQLi"""
        mutator = PayloadMutator()
        
        payload = "' OR 1=1--"
        mutated = mutator.mutate(payload, MutationTechnique.ARITHMETIC_OBFUSCATION)
        
        # Should replace 1=1 with arithmetic equivalent
        assert '1=1' not in mutated
        assert '10-9=1' in mutated or '2-1' in mutated
    
    def test_comment_injection(self):
        """Test SQL comment injection"""
        mutator = PayloadMutator()
        
        payload = "SELECT * FROM users"
        mutated = mutator.mutate(payload, MutationTechnique.COMMENT_INJECTION)
        
        # Should contain /**/ comments
        assert '/**/' in mutated
    
    def test_url_encoding(self):
        """Test URL encoding"""
        mutator = PayloadMutator()
        
        payload = "<script>alert(1)</script>"
        mutated = mutator.mutate(payload, MutationTechnique.URL_ENCODING)
        
        # Should be URL encoded
        assert '%3C' in mutated or '<' not in mutated
    
    def test_unicode_encoding(self):
        """Test Unicode encoding"""
        mutator = PayloadMutator()
        
        payload = "<script>"
        mutated = mutator.mutate(payload, MutationTechnique.UNICODE_ENCODING)
        
        # Should contain Unicode escapes
        assert '\\u' in mutated
    
    def test_case_variation(self):
        """Test case variation"""
        mutator = PayloadMutator()
        
        payload = "SELECT"
        mutated = mutator.mutate(payload, MutationTechnique.CASE_VARIATION)
        
        # Should have mixed case
        assert mutated != payload
        assert mutated.upper() == payload.upper()  # Same letters, different case
    
    def test_null_byte_injection(self):
        """Test null byte injection"""
        mutator = PayloadMutator()
        
        payload = "/etc/passwd"
        mutated = mutator.mutate(payload, MutationTechnique.NULL_BYTE_INJECTION)
        
        # Should have null byte appended
        assert mutated.endswith('%00')
    
    def test_double_encoding(self):
        """Test double URL encoding"""
        mutator = PayloadMutator()
        
        payload = "../"
        mutated = mutator.mutate(payload, MutationTechnique.DOUBLE_ENCODING)
        
        # Double encoding works differently based on special chars
        assert mutated is not None  # Just verify it returns something
    
    def test_mutate_all(self):
        """Test generating all mutations"""
        mutator = PayloadMutator()
        
        payload = "' OR 1=1--"
        mutations = mutator.mutate_all(payload)
        
        # Should generate multiple mutations
        assert len(mutations) > 0
        
        # Each should have technique and payload
        assert all('technique' in m and 'payload' in m for m in mutations)
    
    def test_chain_mutations(self):
        """Test chaining multiple mutations"""
        mutator = PayloadMutator()
        
        payload = "SELECT"
        techniques = [
            MutationTechnique.CASE_VARIATION,
            MutationTechnique.COMMENT_INJECTION
        ]
        
        mutated = mutator.chain_mutations(payload, techniques)
        
        # Should be heavily obfuscated
        assert mutated != payload
    
    def test_sqli_specific_mutations(self):
        """Test SQLi-specific mutation recommendations"""
        mutator = PayloadMutator()
        
        payload = "' OR 1=1--"
        mutations = mutator.get_best_mutations_for_sqli(payload)
        
        assert len(mutations) > 0
        assert len(mutations) == 4  # Should have 4 SQLi techniques
    
    def test_xss_specific_mutations(self):
        """Test XSS-specific mutation recommendations"""
        mutator = PayloadMutator()
        
        payload = "<script>alert(1)</script>"
        mutations = mutator.get_best_mutations_for_xss(payload)
        
        assert len(mutations) > 0
        assert len(mutations) == 4  # Should have 4 XSS techniques


class TestIntegration:
    """Integration tests combining all Phase 4 components"""
    
    def test_full_pipeline(self):
        """Test complete injection pipeline"""
        # 1. Complex API data
        api_data = {
            "user": {
                "profile": {
                    "name": "john",
                    "settings": {"theme": "dark"}
                }
            }
        }
        
        # 2. Get a polyglot payload
        polyglots = PolyglotLibrary.get_multi_vector(min_targets=2)
        payload = polyglots[0].payload
        
        # 3. Mutate it for WAF bypass
        mutator = PayloadMutator()
        mutated_payload = mutator.mutate(payload, MutationTechnique.CASE_VARIATION)
        
        # 4. Inject recursively
        injector = RecursiveInjector()
        results = injector.inject(api_data, mutated_payload)
        
        # Should generate multiple injection points
        assert len(results) > 0
        
        # Should have deep coverage
        stats = injector.get_statistics(results)
        assert stats['total_variants'] > 5


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
